import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Updater } from 'tuf-js';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TestRepository, sha256 } from './helpers/repository.ts';

/**
 * Interoperability: metadata produced by the Nexus builders must be accepted
 * by an independent TUF implementation (tuf-js, the reference JavaScript
 * client). The repository is served over real HTTP with consistent snapshots,
 * and targets are served at their hash-prefixed consistent-snapshot paths.
 */
describe('tuf-js interoperability', () => {
  let repo: TestRepository;
  let server: Server;
  let baseUrl: string;
  let work: string;
  const requests: string[] = [];

  beforeAll(async () => {
    repo = await TestRepository.create({ snapshotHashes: true });
    server = createServer((req, res) => {
      const path = decodeURIComponent(
        new URL(req.url ?? '/', 'http://x').pathname,
      );
      requests.push(path);
      let body: Buffer | null = null;
      if (path.startsWith('/metadata/'))
        body = repo.metadataFile(path.slice('/metadata/'.length));
      else if (path.startsWith('/targets/')) {
        // Consistent snapshot target path: {dir}/{sha256}.{basename}
        const match = /\/([0-9a-f]{64})\.[^/]+$/.exec(path);
        body = match ? (repo.blobs.get(match[1]!) ?? null) : null;
      }
      if (!body) {
        res.writeHead(404).end();
        return;
      }
      res
        .writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': body.length,
        })
        .end(body);
    });
    await new Promise<void>((resolve) =>
      server.listen(0, '127.0.0.1', resolve),
    );
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    work = await mkdtemp(join(tmpdir(), 'nexus-tuf-interop-'));
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(work, { recursive: true, force: true });
  });

  async function updater(name: string, bootstrap: Buffer) {
    const metadataDir = join(work, name, 'metadata');
    const targetDir = join(work, name, 'targets');
    const { mkdir } = await import('node:fs/promises');
    await mkdir(metadataDir, { recursive: true });
    await mkdir(targetDir, { recursive: true });
    await writeFile(join(metadataDir, 'root.json'), bootstrap);
    return {
      metadataDir,
      targetDir,
      updater: new Updater({
        metadataDir,
        metadataBaseUrl: `${baseUrl}/metadata`,
        targetDir,
        targetBaseUrl: `${baseUrl}/targets`,
        config: { fetchRetries: 0 },
      }),
    };
  }

  it('accepts Nexus metadata, finds a target and downloads it with hash verification', async () => {
    const payload = Buffer.from('studio-lite release bytes ✓ — ünïcødé');
    repo.addTarget('server/1.6.1.5/nimauria-server-linux.tar.gz', payload, {
      nexus: {
        releaseId: '0b5f4c39-2a51-4d5c-9b0e-6c1f1f0f8a11',
        component: 'server',
        version: '1.6.1.5',
        channels: ['stable'],
        platform: { os: 'linux', arch: 'x64' },
        kind: 'package',
        security: false,
        notes: 'Ünïcødé notes with "quotes" and \\ backslashes\nand newlines',
      },
    });
    repo.addTarget(
      'nexus/licensing-keys.json',
      JSON.stringify({ keys: [repo.roles.targets.signers[0]!.publicKey] }),
    );
    await repo.publish();

    const {
      updater: client,
      targetDir,
      metadataDir,
    } = await updater('first', repo.bootstrapRoot());
    await client.refresh();
    const info = await client.getTargetInfo(
      'server/1.6.1.5/nimauria-server-linux.tar.gz',
    );
    expect(info).toBeDefined();
    expect(info!.length).toBe(payload.length);
    expect(info!.hashes.sha256).toBe(sha256(payload));
    expect((info!.custom.nexus as { version: string }).version).toBe('1.6.1.5');
    const file = await client.downloadTarget(
      info!,
      join(targetDir, 'artifact.tar.gz'),
    );
    expect((await readFile(file)).equals(payload)).toBe(true);
    expect(requests).toContain(
      `/targets/server/1.6.1.5/${sha256(payload)}.nimauria-server-linux.tar.gz`,
    );
    expect(requests).toContain('/metadata/2.snapshot.json');
    expect(requests).toContain('/metadata/2.targets.json');
    // tuf-js persisted exactly the bytes we published.
    expect(
      (await readFile(join(metadataDir, 'targets.json'))).equals(
        repo.targetsFiles.get(2)!,
      ),
    ).toBe(true);
    expect(await client.getTargetInfo('missing/1.0.0/none')).toBeUndefined();
  });

  it('follows a Nexus root rotation (dual-signed) including key changes', async () => {
    await repo.publishRoot(); // v2
    const old = repo.rotate('root', 2, 2);
    repo.rotate('timestamp');
    repo.rotate('snapshot');
    repo.rotate('targets');
    await repo.publishRoot({ previousSigners: old }); // v3, new keys for every role
    await repo.publish();
    const { updater: client, metadataDir } = await updater(
      'rotated',
      repo.bootstrapRoot(1),
    );
    await client.refresh();
    const persisted = JSON.parse(
      (await readFile(join(metadataDir, 'root.json'))).toString(),
    );
    expect(persisted.signed.version).toBe(3);
    expect(
      await client.getTargetInfo('nexus/licensing-keys.json'),
    ).toBeDefined();
  });

  it('rejects tampered bytes served for a target (tuf-js hash verification)', async () => {
    const payload = Buffer.from('original');
    const target = repo.addTarget('tool/2.0.0/tool.zip', payload);
    await repo.publish();
    repo.blobs.set(target.hashes.sha256, Buffer.from('tampered'));
    const { updater: client, targetDir } = await updater(
      'tampered',
      repo.bootstrapRoot(1),
    );
    await client.refresh();
    const info = await client.getTargetInfo('tool/2.0.0/tool.zip');
    await expect(
      client.downloadTarget(info!, join(targetDir, 'tool.zip')),
    ).rejects.toThrow();
  });

  it('rejects a root signed only by the new keys, as our client does', async () => {
    const fresh = await TestRepository.create();
    const saved = repo;
    repo = fresh;
    try {
      fresh.rotate('root');
      await fresh.publishRoot({ signers: fresh.roles.root.signers });
      const { updater: client } = await updater(
        'bad-root',
        fresh.bootstrapRoot(1),
      );
      await expect(client.refresh()).rejects.toThrow();
    } finally {
      repo = saved;
    }
  });
});
