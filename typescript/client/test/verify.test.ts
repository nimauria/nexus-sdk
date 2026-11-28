import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { TargetsMetadata } from '@nimauria/nexus-tuf';
import {
  FileTrustStore,
  NexusClient,
  evaluateInstallation,
  installedTree,
  treeDigest,
  type RevokedHash,
} from '../src/index.ts';
import { DAY, FakeNexus } from './helpers/fake-nexus.ts';

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

const sha = (b: Buffer | string) =>
  createHash('sha256').update(b).digest('hex');
const PACKAGE: Record<string, string> = {
  'xenon-1.0.0/xenon': 'launcher binary 1.0.0',
  'xenon-1.0.0/lib/core.so': 'core library',
  'xenon-1.0.0/data/README': 'read me',
};
const PACKAGE_TREE = treeDigest(
  Object.entries(PACKAGE).map(([path, content]) => ({
    path,
    sha256: sha(content),
  })),
);

async function setup(options: { clientNow?: () => Date } = {}) {
  const fake = await FakeNexus.start({ product: 'xenon' });
  const dir = await mkdtemp(join(tmpdir(), 'nexus-verify-'));
  cleanups.push(async () => {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  });
  const installer = randomBytes(4096);
  const setupRelease = await fake.publishRelease({
    component: 'launcher',
    version: '1.0.0',
    content: installer,
    filename: 'XenonSetup-1.0.0.exe',
    platform: { os: 'windows', arch: 'x64' },
  });
  const tarball = randomBytes(2048); // stands in for the package archive; only its tree digest matters here
  const pkgRelease = await fake.publishRelease({
    component: 'launcher',
    version: '1.0.0',
    content: tarball,
    filename: 'xenon-1.0.0-linux-x64.tar.gz',
    platform: { os: 'linux', arch: 'x64' },
    treeDigest: PACKAGE_TREE,
  });
  // A free product: no registration, no licence.
  const client = new NexusClient({
    baseUrl: fake.baseUrl,
    product: fake.product,
    bootstrapRoot: fake.bootstrapRoot(),
    trustStore: new FileTrustStore(join(dir, 'state')),
    now: options.clientNow,
    timeoutMs: 5000,
  });
  const install = join(dir, 'install');
  for (const [path, content] of Object.entries(PACKAGE)) {
    const file = join(install, path.replace(/^xenon-1\.0\.0\//, ''));
    await mkdir(join(file, '..'), { recursive: true });
    await writeFile(file, content);
  }
  const installerPath = join(dir, 'XenonSetup-1.0.0.exe');
  await writeFile(installerPath, installer);
  return {
    fake,
    dir,
    client,
    install,
    installer,
    installerPath,
    setupRelease,
    pkgRelease,
  };
}

describe('verifyInstallation', () => {
  it('reports an unmodified download and an unmodified installed package as official', async () => {
    const { client, install, installerPath } = await setup();
    const file = await client.verifyInstallation({ files: [installerPath] });
    expect(file).toMatchObject({
      status: 'official',
      revocation: 'skipped',
      metadata: { refreshed: true, expired: false },
      release: {
        component: 'launcher',
        version: '1.0.0',
        targetPath: 'launcher/1.0.0/XenonSetup-1.0.0.exe',
      },
      files: [
        {
          path: installerPath,
          status: 'official',
          targetPath: 'launcher/1.0.0/XenonSetup-1.0.0.exe',
        },
      ],
    });
    const tree = await client.verifyInstallation({
      directory: install,
      pathPrefix: 'xenon-1.0.0/',
      component: 'launcher',
      version: '1.0.0',
      platform: { os: 'linux', arch: 'x64' },
    });
    expect(tree).toMatchObject({
      status: 'official',
      tree: {
        expected: PACKAGE_TREE,
        actual: PACKAGE_TREE,
        files: 3,
        baseline: 'none',
      },
      release: { targetPath: 'launcher/1.0.0/xenon-1.0.0-linux-x64.tar.gz' },
    });
    expect(tree.files.every((f) => f.status === 'official')).toBe(true);
  });

  it('reports modified files, and names them with an authenticated baseline', async () => {
    const { client, install, installerPath, dir } = await setup();
    const baseline = (
      await installedTree(install, { pathPrefix: 'xenon-1.0.0/' })
    ).files;
    expect(treeDigest(baseline)).toBe(PACKAGE_TREE);

    const repacked = join(dir, 'repacked', 'XenonSetup-1.0.0.exe');
    await mkdir(join(repacked, '..'));
    await writeFile(
      repacked,
      Buffer.concat([randomBytes(16), Buffer.from('adware')]),
    );
    const file = await client.verifyInstallation({
      files: [repacked],
      component: 'launcher',
      version: '1.0.0',
    });
    expect(file.status).toBe('modified');
    expect(file.files[0]).toMatchObject({
      status: 'modified',
      targetPath: 'launcher/1.0.0/XenonSetup-1.0.0.exe',
    });
    // Without an expected release the same bytes are simply unknown.
    expect(
      (await client.verifyInstallation({ files: [repacked] })).status,
    ).toBe('unknown');
    // A genuine file stays official next to a modified one; the result is the worst.
    const both = await client.verifyInstallation({
      files: [installerPath, repacked],
      component: 'launcher',
      version: '1.0.0',
    });
    expect(both.status).toBe('modified');
    expect(both.files.map((f) => f.status)).toEqual(['official', 'modified']);

    await writeFile(join(install, 'lib', 'core.so'), 'patched core');
    await writeFile(join(install, 'extra.dll'), 'injected');
    await rm(join(install, 'data', 'README'));
    const options = {
      directory: install,
      pathPrefix: 'xenon-1.0.0/',
      component: 'launcher',
      version: '1.0.0',
      platform: { os: 'linux' as const, arch: 'x64' as const },
    };
    const plain = await client.verifyInstallation(options);
    expect(plain).toMatchObject({
      status: 'modified',
      tree: { expected: PACKAGE_TREE, baseline: 'none' },
    });
    expect(plain.files.every((f) => f.status === 'unknown')).toBe(true);

    const detailed = await client.verifyInstallation({ ...options, baseline });
    expect(detailed.tree?.baseline).toBe('authenticated');
    const byPath = Object.fromEntries(
      detailed.files.map((f) => [f.path, f.status]),
    );
    expect(byPath).toEqual({
      'xenon-1.0.0/xenon': 'official',
      'xenon-1.0.0/lib/core.so': 'modified',
      'xenon-1.0.0/extra.dll': 'added',
      'xenon-1.0.0/data/README': 'missing',
    });
    // A forged baseline (its digest is not the signed one) is ignored.
    const forged = await client.verifyInstallation({
      ...options,
      baseline: [
        { path: 'xenon-1.0.0/xenon', sha256: sha('launcher binary 1.0.0') },
      ],
    });
    expect(forged.tree?.baseline).toBe('rejected');
    expect(forged.files.every((f) => f.status === 'unknown')).toBe(true);
  });

  it('asks Nexus about revoked releases, which never become official', async () => {
    const { client, fake, install, installerPath, setupRelease, pkgRelease } =
      await setup();
    await fake.revokeRelease(setupRelease, 'withdrawn');
    await fake.revokeRelease(pkgRelease, 'revoked');
    const file = await client.verifyInstallation({ files: [installerPath] });
    expect(file).toMatchObject({
      status: 'revoked',
      revocation: 'checked',
      files: [
        { status: 'revoked', reason: expect.stringMatching(/withdrawn/) },
      ],
    });
    const tree = await client.verifyInstallation({
      directory: install,
      pathPrefix: 'xenon-1.0.0/',
    });
    expect(tree).toMatchObject({ status: 'revoked', revocation: 'checked' });
    expect(tree.files.every((f) => f.status === 'revoked')).toBe(true);
    const lookups = fake.requests.filter((r) =>
      r.path.startsWith('/api/distribution/v1/verify/'),
    );
    expect(lookups.map((r) => r.path)).toContain(
      `/api/distribution/v1/verify/${file.files[0]!.sha256}`,
    );

    // Public verification off: Nexus answers unknown for everything.
    fake.publicVerification = false;
    expect(
      (await client.verifyInstallation({ files: [installerPath] })).status,
    ).toBe('unknown');
    // Lookups disabled, or Nexus unreachable for them.
    fake.publicVerification = true;
    expect(
      await client.verifyInstallation({
        files: [installerPath],
        checkRevocation: false,
      }),
    ).toMatchObject({ status: 'unknown', revocation: 'skipped' });
  });

  it('works offline from the last verified metadata and never trusts expired metadata', async () => {
    let now = Date.now();
    const { client, fake, installerPath } = await setup({
      clientNow: () => new Date(now),
    });
    await client.refreshMetadata();
    const before = fake.requests.length;
    const offline = await client.verifyInstallation({
      files: [installerPath],
      offline: true,
    });
    expect(offline).toMatchObject({
      status: 'official',
      revocation: 'skipped',
      metadata: { refreshed: false },
    });
    expect(fake.requests.length).toBe(before);

    now += 400 * DAY;
    const stale = await client.verifyInstallation({
      files: [installerPath],
      offline: true,
    });
    expect(stale).toMatchObject({
      status: 'unknown',
      metadata: { expired: true },
    });
    expect(stale.reason).toMatch(/expired/);
    expect(stale.files[0]?.status).toBe('official');
  });

  it('marks revocation as unavailable when Nexus cannot answer, and validates input', async () => {
    const { client, fake, dir } = await setup();
    const stray = join(dir, 'stray.bin');
    await writeFile(stray, 'not a release');
    await client.refreshMetadata();
    // Only the lookup fails: the metadata refresh succeeds.
    fake.verifyUnavailable = true;
    expect(await client.verifyInstallation({ files: [stray] })).toMatchObject({
      status: 'unknown',
      revocation: 'unavailable',
    });
    await expect(client.verifyInstallation({})).rejects.toThrow(TypeError);
  });
});

describe('evaluateInstallation interop vectors (shared with the C++ SDK)', () => {
  interface Vector {
    name: string;
    now?: string;
    files?: { path: string; content: string }[];
    tree?: [string, string][];
    options?: Record<string, unknown>;
    revoked?: (RevokedHash & { sha256: string })[];
    expected: unknown;
  }
  const fixtures = JSON.parse(
    readFileSync(
      join(
        import.meta.dirname,
        '../../../fixtures/interop/verification/cases.json',
      ),
      'utf8',
    ),
  ) as {
    now: string;
    pathPrefix: string;
    targets: TargetsMetadata;
    cases: Vector[];
  };
  const text = (s: string) => Buffer.from(s, 'utf8');

  it.each(fixtures.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const prefix = fixtures.pathPrefix;
    const tree = c.tree?.map(([p, x]) => ({
      path: prefix + p,
      sha256: sha(x),
      length: text(x).length,
    }));
    const result = evaluateInstallation(
      fixtures.targets,
      {
        files: (c.files ?? []).map((f) => ({
          path: f.path,
          length: text(f.content).length,
          sha256: sha(f.content),
        })),
        tree: tree
          ? { directory: 'install', files: tree, treeDigest: treeDigest(tree) }
          : null,
      },
      { ...(c.options ?? {}), ...(c.tree ? { pathPrefix: prefix } : {}) },
      {
        now: new Date(c.now ?? fixtures.now),
        refreshed: true,
        revoked: new Map((c.revoked ?? []).map((r) => [r.sha256, r])),
      },
    );
    expect({
      status: result.status,
      release: result.release?.targetPath ?? null,
      tree: result.tree
        ? { status: result.tree.status, baseline: result.tree.baseline }
        : null,
      files: result.files.map((f) => ({
        source: f.source,
        path: f.path,
        status: f.status,
        targetPath: f.targetPath,
      })),
    }).toEqual(c.expected);
  });
});
