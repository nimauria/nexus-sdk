import { createHash, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  cp,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  UnsafeArchiveError,
  UpdateInstaller,
  extractTarGz,
  type InstallerHooks,
  type UpdateReport,
  type VerifiedRelease,
} from '../src/index.ts';
import { buildTar, buildTarGz, type TarEntry } from './helpers/tar-builder.ts';

let root: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'nexus-installer-'));
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

function offerFor(bytes: Buffer, version = '2.0.0'): VerifiedRelease {
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  return {
    release: {
      releaseId: randomUUID(),
      component: 'app',
      version,
      publishedAt: new Date().toISOString(),
      security: false,
      mandatory: false,
      title: '',
      notes: '',
      knownIssues: '',
      installNotes: '',
      rollbackNotes: '',
      artifact: {
        targetPath: `app/${version}/app.tar.gz`,
        filename: 'app.tar.gz',
        length: bytes.length,
        sha256,
        url: '',
        platform: { os: 'any', arch: 'any' },
        mediaType: 'application/gzip',
      },
    },
    targetPath: `app/${version}/app.tar.gz`,
    target: { length: bytes.length, hashes: { sha256 } },
    verifiedAt: new Date(),
  };
}

async function writeArchive(entries: TarEntry[] | Buffer, name = 'pkg.tar.gz') {
  const bytes = Buffer.isBuffer(entries) ? entries : buildTarGz(entries);
  const path = join(root, name);
  await writeFile(path, bytes);
  return { path, bytes, offer: offerFor(bytes) };
}

async function tree(dir: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const walk = async (d: string, prefix: string) => {
    for (const entry of await readdir(d, { withFileTypes: true })) {
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) await walk(join(d, entry.name), rel);
      else out[rel] = await readFile(join(d, entry.name), 'utf8');
    }
  };
  await walk(dir, '');
  return out;
}

describe('extractTarGz', () => {
  it('extracts files and directories, honours stripComponents and PAX long names', async () => {
    const longName = `pkg/${'deep/'.repeat(25)}file.txt`;
    const { path } = await writeArchive([
      { name: 'pkg/', type: '5' },
      { name: 'pkg/bin/', type: '5' },
      { name: 'pkg/bin/run.sh', content: '#!/bin/sh\necho hi\n', mode: 0o4755 },
      { name: 'pkg/README.md', content: 'Ünïcødé readme' },
      { name: 'pkg/empty.txt', content: '' },
      { name: longName, content: 'long' },
      { name: 'pkg/explicit-pax.txt', content: 'pax', pax: true },
    ]);
    const dest = join(root, 'out');
    await mkdir(dest);
    const result = await extractTarGz(path, dest, { stripComponents: 1 });
    expect(result.files).toBe(5);
    const files = await tree(dest);
    expect(files['bin/run.sh']).toBe('#!/bin/sh\necho hi\n');
    expect(files['README.md']).toBe('Ünïcødé readme');
    expect(files['empty.txt']).toBe('');
    expect(files[longName.slice(4)]).toBe('long');
    expect(files['explicit-pax.txt']).toBe('pax');
  });

  const malicious: [string, TarEntry[]][] = [
    ['parent traversal', [{ name: '../evil.txt', content: 'x' }]],
    ['nested traversal', [{ name: 'pkg/a/../../../evil.txt', content: 'x' }]],
    ['absolute POSIX path', [{ name: '/tmp/evil.txt', content: 'x' }]],
    ['Windows drive path', [{ name: 'C:/evil.txt', content: 'x' }]],
    ['backslash traversal', [{ name: '..\\evil.txt', content: 'x' }]],
    ['PAX path traversal', [{ name: '../evil.txt', content: 'x', pax: true }]],
    ['symlink', [{ name: 'pkg/link', type: '2', linkname: '/etc/passwd' }]],
    [
      'symlink then write through it',
      [
        { name: 'pkg/dir', type: '2', linkname: '..' },
        { name: 'pkg/dir/evil.txt', content: 'x' },
      ],
    ],
    ['hard link', [{ name: 'pkg/hard', type: '1', linkname: 'pkg/other' }]],
    ['character device', [{ name: 'pkg/dev', type: '3' }]],
    ['FIFO', [{ name: 'pkg/fifo', type: '6' }]],
    [
      'duplicate file',
      [
        { name: 'pkg/a.txt', content: '1' },
        { name: 'pkg/a.txt', content: '2' },
      ],
    ],
    [
      'case-colliding files',
      [
        { name: 'pkg/A.txt', content: '1' },
        { name: 'pkg/a.txt', content: '2' },
      ],
    ],
    [
      'file then directory beneath it',
      [
        { name: 'pkg/a', content: '1' },
        { name: 'pkg/a/b.txt', content: '2' },
      ],
    ],
    ['Windows reserved name', [{ name: 'pkg/CON.txt', content: 'x' }]],
    ['trailing dot', [{ name: 'pkg/evil.', content: 'x' }]],
    ['colon in name', [{ name: 'pkg/a:stream', content: 'x' }]],
  ];

  for (const [label, entries] of malicious) {
    it(`rejects ${label}`, async () => {
      const { path } = await writeArchive(entries);
      const dest = join(root, 'jail', 'out');
      await mkdir(dest, { recursive: true });
      await expect(extractTarGz(path, dest)).rejects.toBeInstanceOf(
        UnsafeArchiveError,
      );
      expect(existsSync(join(root, 'evil.txt'))).toBe(false);
      expect(existsSync(join(root, 'jail', 'evil.txt'))).toBe(false);
    });
  }

  it('enforces size and entry limits (including decompression bombs)', async () => {
    const { path } = await writeArchive([
      { name: 'big.bin', content: Buffer.alloc(2 * 1024 * 1024) },
    ]);
    const dest = join(root, 'out');
    await mkdir(dest);
    await expect(
      extractTarGz(path, dest, { limits: { maxFileBytes: 1024 * 1024 } }),
    ).rejects.toThrow(/size limit/);
    await rm(dest, { recursive: true });
    await mkdir(dest);
    await expect(
      extractTarGz(path, dest, { limits: { maxTotalBytes: 1024 * 1024 } }),
    ).rejects.toThrow(/limit/);
    const many = await writeArchive(
      Array.from({ length: 20 }, (_, i) => ({
        name: `f${i}.txt`,
        content: 'x',
      })),
      'many.tar.gz',
    );
    const dest2 = join(root, 'out2');
    await mkdir(dest2);
    await expect(
      extractTarGz(many.path, dest2, { limits: { maxEntries: 10 } }),
    ).rejects.toThrow(/too many/);
  });

  it('rejects truncated, corrupt and non-gzip archives', async () => {
    const tar = buildTar([{ name: 'a.txt', content: 'x'.repeat(5000) }]);
    const truncated = await writeArchive(
      gzipSync(tar.subarray(0, 2048)),
      'trunc.tar.gz',
    );
    const dest = join(root, 'out');
    await mkdir(dest);
    await expect(extractTarGz(truncated.path, dest)).rejects.toThrow(
      /truncated/,
    );
    const corrupt = Buffer.from(tar);
    corrupt[10] = corrupt[10]! ^ 0xff; // breaks the header checksum
    const bad = await writeArchive(gzipSync(corrupt), 'bad.tar.gz');
    await rm(dest, { recursive: true });
    await mkdir(dest);
    await expect(extractTarGz(bad.path, dest)).rejects.toThrow(/checksum/);
    const plain = await writeArchive(tar, 'plain.tar');
    await expect(extractTarGz(plain.path, dest)).rejects.toBeInstanceOf(
      UnsafeArchiveError,
    );
    const empty = await writeArchive(
      gzipSync(Buffer.alloc(1024)),
      'empty.tar.gz',
    );
    await expect(extractTarGz(empty.path, dest)).rejects.toThrow(/empty/);
  });
});

describe('UpdateInstaller', () => {
  interface Env {
    installDir: string;
    dataDir: string;
    backupsDir: string;
    reports: UpdateReport[];
    activations: { version: string | null; rollback: boolean }[];
  }

  async function environment(): Promise<Env> {
    const installDir = join(root, 'app', 'current');
    const dataDir = join(root, 'data');
    const backupsDir = join(root, 'backups');
    await mkdir(installDir, { recursive: true });
    await mkdir(dataDir, { recursive: true });
    await mkdir(backupsDir, { recursive: true });
    await writeFile(join(installDir, 'VERSION'), '1.0.0');
    await writeFile(join(installDir, 'app.js'), 'v1');
    await writeFile(join(dataDir, 'db.json'), '{"schema":1,"posts":["hello"]}');
    return { installDir, dataDir, backupsDir, reports: [], activations: [] };
  }

  function hooks(
    env: Env,
    overrides: Partial<InstallerHooks<string>> = {},
  ): InstallerHooks<string> {
    return {
      backup: async () => {
        const target = join(env.backupsDir, `backup-${randomUUID()}`);
        await cp(env.dataDir, target, { recursive: true });
        return target;
      },
      restore: async ({ backup }) => {
        await rm(env.dataDir, { recursive: true, force: true });
        await cp(backup, env.dataDir, { recursive: true });
      },
      migrate: async () => {
        await writeFile(
          join(env.dataDir, 'db.json'),
          '{"schema":2,"posts":["hello"]}',
        );
      },
      activate: async ({ version, rollback }) => {
        env.activations.push({ version, rollback });
      },
      healthCheck: async ({ installDir }) =>
        (await readFile(join(installDir, 'VERSION'), 'utf8')) === '2.0.0',
      ...overrides,
    };
  }

  function installer(
    env: Env,
    overrides: Partial<InstallerHooks<string>> = {},
    preservePaths: string[] = [],
  ) {
    return new UpdateInstaller<string>({
      installDir: env.installDir,
      stripComponents: 1,
      preservePaths,
      hooks: hooks(env, overrides),
      reporter: { reportUpdate: async (r) => void env.reports.push(r) },
    });
  }

  const v2: TarEntry[] = [
    { name: 'app-2.0.0/', type: '5' },
    { name: 'app-2.0.0/VERSION', content: '2.0.0' },
    { name: 'app-2.0.0/app.js', content: 'v2' },
  ];

  it('installs, migrates and keeps the previous version', async () => {
    const env = await environment();
    await writeFile(
      join(env.installDir, 'settings.local.json'),
      '{"mine":true}',
    );
    const { path, offer } = await writeArchive(v2);
    const result = await installer(env, {}, ['settings.local.json']).install({
      offer,
      archivePath: path,
      fromVersion: '1.0.0',
    });
    expect(result.status).toBe('succeeded');
    expect(await tree(env.installDir)).toEqual({
      VERSION: '2.0.0',
      'app.js': 'v2',
      'settings.local.json': '{"mine":true}',
    });
    expect(
      await readFile(join(`${env.installDir}.previous`, 'VERSION'), 'utf8'),
    ).toBe('1.0.0');
    expect(await readFile(join(env.dataDir, 'db.json'), 'utf8')).toContain(
      '"schema":2',
    );
    expect(env.reports.map((r) => r.status)).toEqual(['started', 'succeeded']);
    expect(env.activations).toEqual([{ version: '2.0.0', rollback: false }]);
    expect((await readdir(join(root, 'app'))).sort()).toEqual([
      'current',
      'current.previous',
    ]);
  });

  it('rolls back the program and restores data when the health check fails', async () => {
    const env = await environment();
    const { path, offer } = await writeArchive(v2);
    const result = await installer(env, {
      healthCheck: async () => false,
    }).install({ offer, archivePath: path, fromVersion: '1.0.0' });
    expect(result.status).toBe('rolled_back');
    expect(result.failedStage).toBe('health-checking');
    expect(result.errorCode).toBe('health_check_failed');
    expect(await tree(env.installDir)).toEqual({
      VERSION: '1.0.0',
      'app.js': 'v1',
    });
    expect(await readFile(join(env.dataDir, 'db.json'), 'utf8')).toBe(
      '{"schema":1,"posts":["hello"]}',
    );
    expect(env.activations).toEqual([
      { version: '2.0.0', rollback: false },
      { version: '1.0.0', rollback: true },
    ]);
    expect(env.reports.map((r) => r.status)).toEqual([
      'started',
      'rolled_back',
    ]);
    expect(env.reports[1]).toMatchObject({ errorCode: 'health_check_failed' });
    // No staging, failed or journal leftovers; the program directory list is clean.
    expect((await readdir(join(root, 'app'))).sort()).toEqual(['current']);
  });

  it('rolls back when the health check throws or activation fails', async () => {
    for (const overrides of [
      {
        healthCheck: async () =>
          Promise.reject(new Error('HTTP 500 from /health')),
      },
      {
        activate: async ({ rollback }: { rollback: boolean }) =>
          rollback ? undefined : Promise.reject(new Error('service failed')),
      },
    ] as Partial<InstallerHooks<string>>[]) {
      const env = await environment();
      const { path, offer } = await writeArchive(v2);
      const result = await installer(env, overrides).install({
        offer,
        archivePath: path,
        fromVersion: '1.0.0',
      });
      expect(result.status).toBe('rolled_back');
      expect(await tree(env.installDir)).toEqual({
        VERSION: '1.0.0',
        'app.js': 'v1',
      });
      expect(await readFile(join(env.dataDir, 'db.json'), 'utf8')).toContain(
        '"schema":1',
      );
      await rm(root, { recursive: true, force: true });
      await mkdir(root, { recursive: true });
    }
  });

  it('restores data when the migration fails, without touching the program directory', async () => {
    const env = await environment();
    const { path, offer } = await writeArchive(v2);
    const result = await installer(env, {
      migrate: async () => {
        await writeFile(join(env.dataDir, 'db.json'), 'half-migrated');
        throw new Error('migration exploded at /var/lib/app/db.json');
      },
    }).install({ offer, archivePath: path, fromVersion: '1.0.0' });
    expect(result.status).toBe('rolled_back');
    expect(result.errorCode).toBe('migration_failed');
    expect(await readFile(join(env.dataDir, 'db.json'), 'utf8')).toBe(
      '{"schema":1,"posts":["hello"]}',
    );
    expect(await tree(env.installDir)).toEqual({
      VERSION: '1.0.0',
      'app.js': 'v1',
    });
    expect((await readdir(join(root, 'app'))).sort()).toEqual(['current']);
  });

  it('never extracts a package that does not match its signed target', async () => {
    const env = await environment();
    const { path, offer } = await writeArchive(v2);
    await writeFile(
      path,
      buildTarGz([{ name: 'app-2.0.0/VERSION', content: '6.6.6' }]),
    );
    let backups = 0;
    const result = await installer(env, {
      backup: async () => String(++backups),
    }).install({ offer, archivePath: path, fromVersion: '1.0.0' });
    expect(result.status).toBe('failed');
    expect(result.errorCode).toBe('verify_failed');
    expect(backups).toBe(0);
    expect(await tree(env.installDir)).toEqual({
      VERSION: '1.0.0',
      'app.js': 'v1',
    });
  });

  for (const [label, entries] of [
    [
      'path traversal',
      [...v2, { name: 'app-2.0.0/../../evil.txt', content: 'x' }],
    ],
    ['absolute path', [...v2, { name: '/evil.txt', content: 'x' }]],
    [
      'symlink',
      [...v2, { name: 'app-2.0.0/data', type: '2', linkname: '../../data' }],
    ],
  ] as [string, TarEntry[]][]) {
    it(`rejects a signed but malicious package (${label}) and leaves the installation intact`, async () => {
      const env = await environment();
      const { path, offer } = await writeArchive(entries);
      const result = await installer(env).install({
        offer,
        archivePath: path,
        fromVersion: '1.0.0',
      });
      expect(result.status).toBe('failed');
      expect(result.errorCode).toBe('unsafe_archive');
      expect(result.failedStage).toBe('staging');
      expect(await tree(env.installDir)).toEqual({
        VERSION: '1.0.0',
        'app.js': 'v1',
      });
      expect(existsSync(join(root, 'evil.txt'))).toBe(false);
      expect(existsSync(join(root, 'app', 'evil.txt'))).toBe(false);
      expect((await readdir(join(root, 'app'))).sort()).toEqual(['current']);
      expect(env.reports.at(-1)).toMatchObject({
        status: 'failed',
        errorCode: 'unsafe_archive',
      });
    });
  }

  it('rejects zip packages (unsupported) after verification', async () => {
    const env = await environment();
    const zip = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04]),
      Buffer.alloc(64),
    ]);
    const { path, offer } = await writeArchive(zip, 'pkg.zip');
    const result = await installer(env).install({
      offer,
      archivePath: path,
      fromVersion: '1.0.0',
    });
    expect(result.status).toBe('failed');
    expect(result.errorCode).toBe('unsafe_archive');
    expect(result.error?.message).toMatch(/zip/);
  });

  it('keeps one previous version across successive updates and restores it on rollback', async () => {
    const env = await environment();
    const first = await writeArchive(v2, 'v2.tar.gz');
    expect(
      (
        await installer(env).install({
          offer: first.offer,
          archivePath: first.path,
          fromVersion: '1.0.0',
        })
      ).status,
    ).toBe('succeeded');
    const v3 = await writeArchive(
      [{ name: 'app-3/VERSION', content: '3.0.0' }],
      'v3.tar.gz',
    );
    const failing = await installer(env, {
      healthCheck: async () => false,
    }).install({ offer: v3.offer, archivePath: v3.path, fromVersion: '2.0.0' });
    expect(failing.status).toBe('rolled_back');
    expect(await readFile(join(env.installDir, 'VERSION'), 'utf8')).toBe(
      '2.0.0',
    );
    expect(
      await readFile(join(`${env.installDir}.previous`, 'VERSION'), 'utf8'),
    ).toBe('1.0.0');
    const ok = await installer(env, { healthCheck: async () => true }).install({
      offer: v3.offer,
      archivePath: v3.path,
      fromVersion: '2.0.0',
    });
    expect(ok.status).toBe('succeeded');
    expect(await readFile(join(env.installDir, 'VERSION'), 'utf8')).toBe(
      '3.0.0',
    );
    expect(
      await readFile(join(`${env.installDir}.previous`, 'VERSION'), 'utf8'),
    ).toBe('2.0.0');
    expect((await readdir(join(root, 'app'))).sort()).toEqual([
      'current',
      'current.previous',
    ]);
  });

  it('supports a first installation and refuses concurrent updates', async () => {
    const installDir = join(root, 'fresh', 'app');
    const { path, offer } = await writeArchive(v2);
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const slow = new UpdateInstaller({
      installDir,
      stripComponents: 1,
      hooks: { backup: () => gate, healthCheck: async () => true },
    });
    const running = slow.install({
      offer,
      archivePath: path,
      fromVersion: null,
    });
    await new Promise((resolve) => setTimeout(resolve, 50));
    const second = new UpdateInstaller({
      installDir,
      stripComponents: 1,
      hooks: { healthCheck: async () => true },
    });
    await expect(
      second.install({ offer, archivePath: path, fromVersion: null }),
    ).rejects.toMatchObject({ code: 'update_in_progress' });
    release();
    const result = await running;
    expect(result.status).toBe('succeeded');
    expect(result.previousDir).toBeNull();
    expect(await tree(installDir)).toEqual({
      VERSION: '2.0.0',
      'app.js': 'v2',
    });
  });

  it('recovers after a crash in the middle of the directory swap', async () => {
    const env = await environment();
    const inst = installer(env);
    // Simulate a crash after "current → .previous" but before "staging → current".
    await rename(env.installDir, `${env.installDir}.previous`);
    await mkdir(`${env.installDir}.staging-abc`);
    await writeFile(
      `${env.installDir}.nexus-journal.json`,
      JSON.stringify({
        state: 'swapping',
        installDir: env.installDir,
        previousDir: `${env.installDir}.previous`,
        displacedPrevious: null,
        hadCurrent: true,
        fromVersion: '1.0.0',
        toVersion: '2.0.0',
      }),
    );
    await writeFile(`${env.installDir}.nexus-lock`, '{}');
    expect(await inst.recover()).toEqual({
      action: 'restored_previous',
      needsDataRestore: true,
    });
    expect(await tree(env.installDir)).toEqual({
      VERSION: '1.0.0',
      'app.js': 'v1',
    });
    expect((await readdir(join(root, 'app'))).sort()).toEqual(['current']);

    // Simulate a crash after the swap completed but before the health check confirmed it.
    await rename(env.installDir, `${env.installDir}.previous`);
    await mkdir(env.installDir);
    await writeFile(join(env.installDir, 'VERSION'), '2.0.0');
    await writeFile(
      `${env.installDir}.nexus-journal.json`,
      JSON.stringify({
        state: 'swapped',
        installDir: env.installDir,
        previousDir: `${env.installDir}.previous`,
        displacedPrevious: null,
        hadCurrent: true,
        fromVersion: '1.0.0',
        toVersion: '2.0.0',
      }),
    );
    expect((await inst.recover()).action).toBe('restored_previous');
    expect(await readFile(join(env.installDir, 'VERSION'), 'utf8')).toBe(
      '1.0.0',
    );
    // Nothing to do without a journal.
    expect(await inst.recover()).toEqual({
      action: 'none',
      needsDataRestore: false,
    });
  });
});
