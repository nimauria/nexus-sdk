import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  FileTrustStore,
  NexusClient,
  NexusProtocolError,
  NexusUnavailableError,
  NexusVerificationError,
  UpdateInstaller,
  type UpdateCheckRequest,
  type UpdateCheckResult,
} from '../src/index.ts';
import { DAY, FakeNexus } from './helpers/fake-nexus.ts';
import { buildTarGz } from './helpers/tar-builder.ts';

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

const request: UpdateCheckRequest = {
  component: 'server',
  installedVersion: '1.6.1.4',
  channel: 'stable',
  platform: { os: 'linux', arch: 'x64' },
};

function packageFor(version: string, extra: Record<string, string> = {}) {
  return buildTarGz([
    { name: `studio-${version}/`, type: '5' },
    { name: `studio-${version}/VERSION`, content: version },
    {
      name: `studio-${version}/app.js`,
      content: `console.log(${JSON.stringify(version)});\n`,
    },
    ...Object.entries(extra).map(([name, content]) => ({
      name: `studio-${version}/${name}`,
      content,
    })),
  ]);
}

async function setup(
  options: { clientNow?: () => Date; serverNow?: () => Date } = {},
) {
  const fake = await FakeNexus.start({ now: options.serverNow });
  const dir = await mkdtemp(join(tmpdir(), 'nexus-client-'));
  cleanups.push(async () => {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  });
  const makeClient = (
    overrides: Partial<ConstructorParameters<typeof NexusClient>[0]> = {},
  ) =>
    new NexusClient({
      baseUrl: fake.baseUrl,
      product: fake.product,
      bootstrapRoot: fake.bootstrapRoot(),
      trustStore: new FileTrustStore(join(dir, 'state')),
      now: options.clientNow,
      timeoutMs: 5000,
      downloadIdleTimeoutMs: 5000,
      ...overrides,
    });
  return { fake, dir, client: makeClient(), makeClient };
}

function available(result: UpdateCheckResult) {
  if (result.status !== 'update_available')
    throw new Error(`expected update_available, got ${result.status}`);
  return result;
}

async function rejection(promise: Promise<unknown>): Promise<Error> {
  return promise.then(
    () => {
      throw new Error('expected rejection');
    },
    (e: Error) => e,
  );
}

describe('update check, download, verify, install, report', () => {
  it('runs the happy path end to end', async () => {
    const { fake, dir, client } = await setup();
    const credentials = await client.register({
      channel: 'stable',
      platform: request.platform,
      version: '1.6.1.4',
    });
    expect(credentials.token).toMatch(/^nxi_/);
    const release = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });

    const result = available(await client.checkForUpdate(request));
    expect(result.offer.release.version).toBe('1.6.1.5');
    expect(result.offer.target.hashes.sha256).toBe(release.sha256);
    expect(result.offer.release.notes).toContain('Release notes');
    const checkRequest = fake.requests.find((r) =>
      r.path.endsWith('/updates/check'),
    )!;
    expect(checkRequest.headers['nexus-protocol']).toBe('1');
    expect(checkRequest.headers.authorization).toMatch(/^Bearer nxi_/);

    const progress: number[] = [];
    const archive = join(dir, 'downloads', 'server.tar.gz');
    await mkdir(join(dir, 'downloads'));
    const download = await client.downloadArtifact(result.offer, archive, {
      onProgress: (p) => progress.push(p.receivedBytes),
    });
    expect(download.sha256).toBe(release.sha256);
    expect(progress.at(-1)).toBe(release.length);
    expect(existsSync(`${archive}.partial`)).toBe(false);
    expect(existsSync(`${archive}.partial.json`)).toBe(false);

    const installDir = join(dir, 'app', 'current');
    await mkdir(installDir, { recursive: true });
    await writeFile(join(installDir, 'VERSION'), '1.6.1.4');
    await writeFile(join(installDir, 'local.json'), '{"site":"mine"}');
    const stages: string[] = [];
    const installer = new UpdateInstaller({
      installDir,
      stripComponents: 1,
      preservePaths: ['local.json'],
      reporter: client,
      onStage: (stage) => stages.push(stage),
      hooks: {
        backup: async () => 'backup-1',
        healthCheck: async ({ installDir: d }) =>
          (await readFile(join(d, 'VERSION'), 'utf8')) === '1.6.1.5',
      },
    });
    const outcome = await installer.install({
      offer: result.offer,
      archivePath: archive,
      fromVersion: '1.6.1.4',
    });
    expect(outcome.status).toBe('succeeded');
    expect(await readFile(join(installDir, 'VERSION'), 'utf8')).toBe('1.6.1.5');
    expect(await readFile(join(installDir, 'local.json'), 'utf8')).toBe(
      '{"site":"mine"}',
    );
    expect(await readFile(join(installer.previousDir, 'VERSION'), 'utf8')).toBe(
      '1.6.1.4',
    );
    expect(stages).toEqual([
      'verifying',
      'backing-up',
      'staging',
      'migrating',
      'installing',
      'activating',
      'health-checking',
      'succeeded',
    ]);
    expect(fake.reports.map((r) => r.status)).toEqual(['started', 'succeeded']);
    expect(fake.reports[1]).toMatchObject({
      releaseId: release.releaseId,
      fromVersion: '1.6.1.4',
      toVersion: '1.6.1.5',
      product: 'studio-lite',
    });
    expect(fake.reports[1]!.installationId).toBe(credentials.installationId);

    // Afterwards the client is up to date.
    expect(
      (await client.checkForUpdate({ ...request, installedVersion: '1.6.1.5' }))
        .status,
    ).toBe('up_to_date');
    await client.reportStatus({
      version: '1.6.1.5',
      channel: 'stable',
      platform: request.platform,
      health: 'healthy',
    });
    expect(fake.statuses).toHaveLength(1);
  });

  it('works anonymously for public products and persists metadata across restarts', async () => {
    const { fake, makeClient } = await setup();
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    available(await makeClient().checkForUpdate(request));
    expect(
      fake.requests.find((r) => r.path.endsWith('/updates/check'))!.headers
        .authorization,
    ).toBeUndefined();
    const metadataRequests = fake.requests.filter((r) =>
      r.path.includes('/tuf/'),
    ).length;
    // A restarted client probes the next root and fetches timestamp + snapshot; the
    // unchanged targets metadata is reused from the persisted store.
    const result = available(await makeClient().checkForUpdate(request));
    expect(result.offer.release.version).toBe('1.6.1.5');
    const fetched = fake.requests
      .filter((r) => r.path.includes('/tuf/'))
      .slice(metadataRequests)
      .map((r) => r.path.split('/').pop());
    expect(fetched).toEqual([
      '2.root.json',
      'timestamp.json',
      '2.snapshot.json',
    ]);
  });

  it('verifies every required intermediate release', async () => {
    const { fake, client } = await setup();
    const step = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    await fake.publishRelease({
      component: 'server',
      version: '1.7.0.0',
      content: packageFor('1.7.0.0'),
    });
    fake.mutateCheck = (response) => {
      const update = response.update as Record<string, unknown>;
      update.requires = [fake.offerFor(step)];
      update.stepping = true;
      return response;
    };
    const result = available(await client.checkForUpdate(request));
    expect(result.requires.map((r) => r.release.version)).toEqual(['1.6.1.5']);
    // An unsigned requirement is rejected.
    fake.mutateCheck = (response) => {
      const update = response.update as Record<string, unknown>;
      update.requires = [
        {
          ...fake.offerFor(step),
          artifact: {
            ...fake.offerFor(step).artifact,
            targetPath: 'server/1.6.1.5/other.tar.gz',
            filename: 'other.tar.gz',
          },
        },
      ];
      return response;
    };
    const error = await rejection(client.checkForUpdate(request));
    expect(error).toBeInstanceOf(NexusVerificationError);
    expect((error as NexusVerificationError).code).toBe('offer_not_signed');
  });

  it('returns blocked and up_to_date results without installing anything', async () => {
    const { fake, client } = await setup();
    expect((await client.checkForUpdate(request)).status).toBe('up_to_date');
    fake.mutateCheck = (response) => ({
      ...response,
      status: 'blocked',
      update: null,
      blocked: {
        reason: 'updater_too_old',
        detail: 'Upgrade the updater.',
        minimumUpdaterVersion: '2.0.0',
      },
    });
    const result = await client.checkForUpdate(request);
    expect(result.status).toBe('blocked');
    if (result.status === 'blocked')
      expect(result.blocked.minimumUpdaterVersion).toBe('2.0.0');
  });
});

describe('a compromised or faulty API cannot get unsigned bytes installed', () => {
  it('rejects a tampered artifact and leaves nothing at the destination', async () => {
    const { fake, dir, client } = await setup();
    const content = packageFor('1.6.1.5');
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content,
    });
    const result = available(await client.checkForUpdate(request));
    const tampered = Buffer.from(content);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0xff;
    fake.download.overrideBody = tampered;
    const destination = join(dir, 'server.tar.gz');
    const error = await rejection(
      client.downloadArtifact(result.offer, destination),
    );
    expect(error).toBeInstanceOf(NexusVerificationError);
    expect((error as NexusVerificationError).code).toBe('hash_mismatch');
    expect(existsSync(destination)).toBe(false);
    expect(existsSync(`${destination}.partial`)).toBe(false);
    // A longer body is cut off at the signed length.
    fake.download.overrideBody = Buffer.concat([content, Buffer.from('extra')]);
    const longer = await rejection(
      client.downloadArtifact(result.offer, destination),
    );
    expect((longer as NexusVerificationError).code).toBe('length_mismatch');
    expect(existsSync(destination)).toBe(false);
  });

  it('rejects an offer whose target is not in the signed metadata', async () => {
    const { fake, client } = await setup();
    const release = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    fake.mutateCheck = (response) => {
      const offer = fake.offerFor(release);
      offer.version = '1.6.1.9';
      offer.artifact = {
        ...offer.artifact,
        targetPath: 'server/1.6.1.9/studio-lite-1.6.1.9.tar.gz',
        filename: 'studio-lite-1.6.1.9.tar.gz',
      };
      return {
        ...response,
        update: {
          release: offer,
          stepping: false,
          mandatory: true,
          requires: [],
        },
      };
    };
    const error = await rejection(client.checkForUpdate(request));
    expect((error as NexusVerificationError).code).toBe('offer_not_signed');
  });

  it('rejects offers that do not match the signed target (hash, length, version, component, release id)', async () => {
    const { fake, client } = await setup();
    const release = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    const other = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.6',
      content: packageFor('1.6.1.6'),
      hidden: true,
    });
    const variants: ((offer: ReturnType<FakeNexus['offerFor']>) => void)[] = [
      (o) => (o.artifact.sha256 = other.sha256),
      (o) => (o.artifact.length += 1),
      (o) => (o.version = '1.6.1.6'),
      (o) => (o.releaseId = other.releaseId),
      (o) =>
        (o.artifact = {
          ...o.artifact,
          targetPath: other.targetPath,
          filename: other.filename,
        }),
    ];
    for (const mutate of variants) {
      fake.mutateCheck = (response) => {
        const offer = fake.offerFor(release);
        mutate(offer);
        return {
          ...response,
          update: {
            release: offer,
            stepping: false,
            mandatory: false,
            requires: [],
          },
        };
      };
      const error = await rejection(client.checkForUpdate(request));
      expect(error).toBeInstanceOf(NexusVerificationError);
      expect((error as NexusVerificationError).code).toBe('offer_mismatch');
    }
  });

  it('rejects downgrades and same-version offers', async () => {
    const { fake, client } = await setup();
    const old = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.3',
      content: packageFor('1.6.1.3'),
    });
    const same = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.4',
      content: packageFor('1.6.1.4'),
    });
    for (const release of [old, same]) {
      fake.mutateCheck = (response) => ({
        ...response,
        status: 'update_available',
        update: {
          release: fake.offerFor(release),
          stepping: false,
          mandatory: true,
          requires: [],
        },
      });
      const error = await rejection(client.checkForUpdate(request));
      expect((error as NexusVerificationError).code).toBe('downgrade');
    }
  });

  it('refuses artifact URLs on untrusted origins and cross-origin API redirects', async () => {
    const { fake, client } = await setup();
    const release = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    fake.mutateCheck = (response) => {
      const offer = fake.offerFor(release);
      offer.artifact.url = 'https://evil.example/payload.tar.gz';
      return {
        ...response,
        update: {
          release: offer,
          stepping: false,
          mandatory: false,
          requires: [],
        },
      };
    };
    const result = available(await client.checkForUpdate(request));
    const error = await rejection(
      client.downloadArtifact(result.offer, join(tmpdir(), 'never.tar.gz')),
    );
    expect((error as NexusVerificationError).code).toBe('untrusted_url');

    fake.mutateCheck = null;
    fake.redirectApiTo = 'http://localhost:1';
    const redirect = await rejection(client.checkForUpdate(request));
    expect(redirect).toBeInstanceOf(NexusProtocolError);
    expect((redirect as NexusProtocolError).code).toBe('cross_origin_redirect');
  });

  it('rejects malformed responses', async () => {
    const { fake, client } = await setup();
    fake.mutateCheck = (response) => ({ ...response, status: 'maybe' });
    expect(await rejection(client.checkForUpdate(request))).toBeInstanceOf(
      NexusProtocolError,
    );
    fake.mutateCheck = (response) => ({ ...response, product: 'xenon' });
    expect(await rejection(client.checkForUpdate(request))).toBeInstanceOf(
      NexusProtocolError,
    );
    fake.mutateCheck = (response) => ({
      ...response,
      status: 'update_available',
      update: null,
    });
    expect(await rejection(client.checkForUpdate(request))).toBeInstanceOf(
      NexusProtocolError,
    );
  });
});

describe('resumable downloads', () => {
  it('resumes an interrupted download with Range', async () => {
    const { fake, dir, client } = await setup();
    const content = Buffer.concat([
      packageFor('1.6.1.5', {
        'big.bin': randomBytes(150_000).toString('base64'),
      }),
      Buffer.alloc(0),
    ]);
    const release = await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content,
    });
    const result = available(await client.checkForUpdate(request));
    fake.download.cutAfterBytes = 1000;
    fake.download.failures = 1;
    const destination = join(dir, 'server.tar.gz');
    const error = await rejection(
      client.downloadArtifact(result.offer, destination),
    );
    expect(error).toBeInstanceOf(NexusUnavailableError);
    expect(existsSync(destination)).toBe(false);
    const partialSize = (await stat(`${destination}.partial`)).size;
    expect(partialSize).toBeGreaterThan(0);
    expect(partialSize).toBeLessThan(release.length);

    const progress: { receivedBytes: number; resumed: boolean }[] = [];
    const done = await client.downloadArtifact(result.offer, destination, {
      onProgress: (p) => progress.push(p),
    });
    expect(done.resumed).toBe(true);
    expect(done.sha256).toBe(release.sha256);
    expect(fake.download.log.at(-1)).toEqual({
      range: `bytes=${partialSize}-`,
      ifRange: `"${release.sha256}"`,
      status: 206,
    });
    expect(progress[0]!.receivedBytes).toBeGreaterThan(partialSize);
    expect((await readFile(destination)).equals(content)).toBe(true);
  });

  it('restarts from scratch when the server ignores Range or the ETag changed', async () => {
    const { fake, dir, client } = await setup();
    const content = packageFor('1.6.1.5', {
      'big.bin': randomBytes(80_000).toString('base64'),
    });
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content,
    });
    const result = available(await client.checkForUpdate(request));
    const destination = join(dir, 'server.tar.gz');

    fake.download.cutAfterBytes = 500;
    fake.download.failures = 1;
    await rejection(client.downloadArtifact(result.offer, destination));
    fake.download.ignoreRange = true;
    const restarted = await client.downloadArtifact(result.offer, destination);
    expect(fake.download.log.at(-1)).toMatchObject({
      range: expect.stringMatching(/^bytes=\d+-$/),
      status: 200,
    });
    expect((await readFile(restarted.path)).equals(content)).toBe(true);

    await rm(destination);
    fake.download.ignoreRange = false;
    fake.download.failures = 1;
    await rejection(client.downloadArtifact(result.offer, destination));
    fake.download.etag = '"changed"';
    const again = await client.downloadArtifact(result.offer, destination);
    // If-Range carried the old ETag, so the server answered with the full body.
    expect(fake.download.log.at(-1)).toMatchObject({
      ifRange: expect.stringMatching(/^"[0-9a-f]{64}"$/),
      status: 200,
    });
    expect((await readFile(again.path)).equals(content)).toBe(true);
  });

  it('keeps bytes that arrived before the connection broke, however slow the disk', async () => {
    const { fake, dir, makeClient } = await setup();
    const content = packageFor('1.6.1.5', {
      'big.bin': randomBytes(80_000).toString('base64'),
    });
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content,
    });
    // The first download delivers 1000 bytes and then breaks one event-loop
    // turn later, before any disk I/O (the sidecar fsync) can complete. An
    // errored stream drops chunks nobody has read yet, so the client must
    // read them before it touches the disk.
    let broken = false;
    const client = makeClient({
      fetch: async (input, init) => {
        const response = await fetch(input, init);
        if (broken || !String(input).includes('/downloads/v1/'))
          return response;
        broken = true;
        const bytes = Buffer.from(await response.arrayBuffer());
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(bytes.subarray(0, 1000));
            setImmediate(() => controller.error(new TypeError('terminated')));
          },
        });
        return new Response(body, {
          status: response.status,
          headers: response.headers,
        });
      },
    });
    const result = available(await client.checkForUpdate(request));
    const destination = join(dir, 'server.tar.gz');
    const error = await rejection(
      client.downloadArtifact(result.offer, destination),
    );
    expect(error).toBeInstanceOf(NexusUnavailableError);
    expect((await stat(`${destination}.partial`)).size).toBe(1000);

    const done = await client.downloadArtifact(result.offer, destination);
    expect(done.resumed).toBe(true);
    expect(fake.download.log.at(-1)).toMatchObject({
      range: 'bytes=1000-',
      status: 206,
    });
    expect((await readFile(destination)).equals(content)).toBe(true);
  });

  it('discards a partial file that belongs to a different artifact', async () => {
    const { fake, dir, client } = await setup();
    const content = packageFor('1.6.1.5');
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content,
    });
    const result = available(await client.checkForUpdate(request));
    const destination = join(dir, 'server.tar.gz');
    await writeFile(`${destination}.partial`, 'garbage from another download');
    await writeFile(
      `${destination}.partial.json`,
      JSON.stringify({ sha256: '0'.repeat(64), length: 5, etag: null }),
    );
    const done = await client.downloadArtifact(result.offer, destination);
    expect(done.resumed).toBe(false);
    expect((await readFile(destination)).equals(content)).toBe(true);
  });
});

describe('availability and protocol errors', () => {
  it('maps 5xx, connection resets and unreachable servers to NexusUnavailableError, leaving the installation untouched', async () => {
    const { fake, dir, client, makeClient } = await setup();
    const installDir = join(dir, 'app');
    await mkdir(installDir);
    await writeFile(join(installDir, 'VERSION'), '1.6.1.4');
    fake.mode = 'http503';
    const e503 = await rejection(client.checkForUpdate(request));
    expect(e503).toBeInstanceOf(NexusUnavailableError);
    expect((e503 as NexusUnavailableError).status).toBe(503);
    fake.mode = 'reset';
    expect(await rejection(client.checkForUpdate(request))).toBeInstanceOf(
      NexusUnavailableError,
    );
    const unreachable = makeClient({ baseUrl: 'http://127.0.0.1:9' });
    expect(await rejection(unreachable.checkForUpdate(request))).toBeInstanceOf(
      NexusUnavailableError,
    );
    const slow = makeClient({
      timeoutMs: 50,
      fetch: (_input, init) =>
        new Promise((_resolve, reject) =>
          init?.signal?.addEventListener('abort', () =>
            reject(init.signal!.reason),
          ),
        ),
    });
    const timeout = await rejection(slow.checkForUpdate(request));
    expect(timeout).toBeInstanceOf(NexusUnavailableError);
    expect(await readFile(join(installDir, 'VERSION'), 'utf8')).toBe('1.6.1.4');
  });

  it('reports metadata outages during verification as unavailable', async () => {
    const { fake, client } = await setup();
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    const original = fake.repo.timestamp;
    fake.repo.timestamp = null as unknown as Buffer; // metadataFile() → 404/500
    const error = await rejection(client.checkForUpdate(request));
    expect(error).toBeInstanceOf(NexusUnavailableError);
    fake.repo.timestamp = original;
    available(await client.checkForUpdate(request));
  });

  it('surfaces unsupported protocol errors with the supported versions', async () => {
    const { fake, client } = await setup();
    fake.supportedProtocols = [2];
    const error = await rejection(client.checkForUpdate(request));
    expect(error).toBeInstanceOf(NexusProtocolError);
    expect((error as NexusProtocolError).code).toBe('unsupported_protocol');
    expect((error as NexusProtocolError).supported).toEqual([2]);
  });

  it('rejects expired metadata (freeze attack) instead of offering updates', async () => {
    let clientTime = Date.now();
    const { fake, client } = await setup({
      clientNow: () => new Date(clientTime),
    });
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    clientTime += 2 * DAY; // the server keeps serving a timestamp that expired
    const error = await rejection(client.checkForUpdate(request));
    expect(error).toBeInstanceOf(NexusVerificationError);
    expect((error as NexusVerificationError).code).toBe('metadata_expired');
  });

  it('detects a rollback of metadata across client restarts', async () => {
    const { fake, makeClient } = await setup();
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.5',
      content: packageFor('1.6.1.5'),
    });
    const oldTimestamp = fake.repo.timestamp;
    await fake.publishRelease({
      component: 'server',
      version: '1.6.1.6',
      content: packageFor('1.6.1.6'),
    });
    available(await makeClient().checkForUpdate(request));
    fake.repo.timestamp = oldTimestamp;
    fake.releases.pop();
    const error = await rejection(makeClient().checkForUpdate(request));
    expect((error as NexusVerificationError).code).toBe('metadata_rollback');
  });

  it('sanitises update reports before sending them', async () => {
    const { fake, client } = await setup();
    await client.reportUpdate({
      releaseId: '0b5f4c39-2a51-4d5c-9b0e-6c1f1f0f8a11',
      fromVersion: '1.0.0',
      toVersion: '1.1.0',
      status: 'failed',
      errorCode: 'Migration Failed!',
      errorMessage: `EACCES: permission denied, open '/home/alice/site/config.json' (C:\\Users\\alice\\x) see https://x.example/t?token=abc mail bob@example.com\n${'z'.repeat(800)}`,
      durationMs: 1234.6,
    });
    const report = fake.reports[0]!;
    expect(report.errorCode).toBe('unknown');
    expect(String(report.errorMessage)).not.toMatch(/alice|token|bob@|\n/);
    expect(String(report.errorMessage)).toContain('[path]');
    expect(Array.from(String(report.errorMessage)).length).toBeLessThanOrEqual(
      500,
    );
    expect(report.durationMs).toBe(1235);
  });
});
