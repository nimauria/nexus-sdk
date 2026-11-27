import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { InMemorySigner, rawPublicKey } from '@nimauria/nexus-tuf';
import { createPublicKey } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  FileTrustStore,
  NexusClient,
  NexusRequestError,
  NexusVerificationError,
  deviceKeyIds,
  evaluateLease,
} from '../src/index.ts';
import { DAY, FakeNexus } from './helpers/fake-nexus.ts';

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

const LICENCE = 'stud-ab12-cd34-ef56';

async function setup() {
  const fake = await FakeNexus.start();
  await fake.publishLicensingKeys();
  fake.addLicence(LICENCE, { type: 'indie_programme' });
  const dir = await mkdtemp(join(tmpdir(), 'nexus-licensing-'));
  cleanups.push(async () => {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  });
  const makeClient = (
    options: Partial<ConstructorParameters<typeof NexusClient>[0]> = {},
  ) =>
    new NexusClient({
      baseUrl: fake.baseUrl,
      product: fake.product,
      bootstrapRoot: fake.bootstrapRoot(),
      trustStore: new FileTrustStore(join(dir, 'state')),
      timeoutMs: 5000,
      ...options,
    });
  const client = makeClient();
  const credentials = await client.register({
    channel: 'stable',
    platform: { os: 'linux', arch: 'x64' },
    version: '1.6.1.5',
  });
  return { fake, dir, client, makeClient, credentials };
}

const offline = async () => {
  throw new TypeError('fetch failed: network is down');
};

describe('licensing', () => {
  it('activates with a device-bound proof and verifies the lease through signed TUF keys', async () => {
    const { fake, client, credentials } = await setup();
    const result = await client.activate(LICENCE.toLowerCase());
    expect(result.verification.state).toBe('valid');
    expect(result.licence.type).toBe('indie_programme');
    const lease = result.lease.signed;
    expect(lease.installationId).toBe(credentials.installationId);
    expect(lease.deviceKeyId).toMatch(/^[0-9a-f]{64}$/);
    // The server verified the proof over the upper-cased key (see FakeNexus).
    const activation = fake.requests.find(
      (r) => r.path === '/api/licensing/v1/activate',
    )!;
    expect(
      (activation.body as { devicePublicKey: string }).devicePublicKey,
    ).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect((activation.body as { deviceProof: string }).deviceProof).toMatch(
      /^[A-Za-z0-9_-]{86}$/,
    );
    // Keys were fetched via the signed target and the download endpoint.
    expect(
      fake.requests.some((r) => r.path.endsWith('/licensing-keys.json')),
    ).toBe(true);
    expect((await client.verifyLease()).state).toBe('valid');
  });

  it('reports refresh_due and expired as time passes, and refreshes the lease', async () => {
    const { client } = await setup();
    await client.activate(LICENCE);
    const now = Date.now();
    expect(
      (await client.verifyLease(undefined, new Date(now + 8 * DAY))).state,
    ).toBe('refresh_due');
    const expired = await client.verifyLease(
      undefined,
      new Date(now + 31 * DAY),
    );
    expect(expired).toMatchObject({
      state: 'expired',
      reason: 'lease_expired',
    });
    const before = (await client.cachedLease())!.signed.leaseId;
    expect((await client.refreshLease()).state).toBe('valid');
    expect((await client.cachedLease())!.signed.leaseId).not.toBe(before);
  });

  it('verifies the cached lease fully offline after a restart', async () => {
    const { client, makeClient } = await setup();
    await client.activate(LICENCE);
    const restarted = makeClient({ fetch: offline });
    expect(await restarted.verifyLease()).toMatchObject({
      state: 'valid',
      reason: null,
    });
    expect(
      (await restarted.verifyLease(undefined, new Date(Date.now() + 40 * DAY)))
        .state,
    ).toBe('expired');
  });

  it('rejects tampered, foreign-signed and mismatched leases', async () => {
    const { fake, client, credentials } = await setup();
    await client.activate(LICENCE);
    const genuine = (await client.cachedLease())!;
    const tampered = {
      ...genuine,
      signed: { ...genuine.signed, validUntil: '2099-01-01T00:00:00.000Z' },
    };
    expect(await client.verifyLease(tampered)).toMatchObject({
      state: 'invalid',
      reason: 'bad_signature',
    });

    const rogue = InMemorySigner.generate();
    const forged = await fake.issueLease(credentials.installationId, {}, rogue);
    expect(await client.verifyLease(forged)).toMatchObject({
      state: 'invalid',
      reason: 'bad_signature',
    });

    const otherInstallation = await fake.issueLease(
      '5d0f4b8e-9a4c-4b6f-8d77-0c6a1f2e3b4c',
    );
    expect(await client.verifyLease(otherInstallation)).toMatchObject({
      state: 'invalid',
      reason: 'wrong_installation',
    });

    const otherProduct = await fake.issueLease(credentials.installationId, {
      product: 'xenon',
    });
    expect(await client.verifyLease(otherProduct)).toMatchObject({
      state: 'invalid',
      reason: 'wrong_product',
    });

    const otherDevice = await fake.issueLease(credentials.installationId, {
      deviceKeyId: 'ab'.repeat(32),
    });
    expect(await client.verifyLease(otherDevice)).toMatchObject({
      state: 'invalid',
      reason: 'wrong_device',
    });

    const suspended = await fake.issueLease(credentials.installationId, {
      status: 'suspended',
    });
    expect(await client.verifyLease(suspended)).toMatchObject({
      state: 'invalid',
      reason: 'licence_suspended',
    });

    const licenceExpired = await fake.issueLease(credentials.installationId, {
      status: 'expired',
    });
    expect(await client.verifyLease(licenceExpired)).toMatchObject({
      state: 'expired',
      reason: 'licence_expired',
    });

    const future = await fake.issueLease(credentials.installationId, {
      issuedAt: new Date(Date.now() + DAY).toISOString(),
    });
    expect(await client.verifyLease(future)).toMatchObject({
      state: 'invalid',
      reason: 'not_yet_valid',
    });

    expect(await client.verifyLease({ nonsense: true })).toMatchObject({
      state: 'invalid',
      reason: 'malformed',
    });
  });

  it('trusts licensing keys only through the signed target', async () => {
    const { fake, client, credentials } = await setup();
    // A key that is published as a target *without* being the signed licensing keys file is not trusted.
    const unlisted = InMemorySigner.generate();
    const lease = await fake.issueLease(
      credentials.installationId,
      {},
      unlisted,
    );
    expect((await client.verifyLease(lease)).reason).toBe('bad_signature');
    // Rotating licensing keys through a new signed target is picked up online.
    await fake.publishLicensingKeys([
      fake.licensingSigner.publicKey,
      unlisted.publicKey,
    ]);
    expect((await client.verifyLease(lease)).state).toBe('valid');
  });

  it('ignores a tampered local licensing-keys cache when offline', async () => {
    const { fake, dir, client, makeClient, credentials } = await setup();
    await client.activate(LICENCE);
    const rogue = InMemorySigner.generate();
    const store = new FileTrustStore(join(dir, 'state'));
    await store.saveState(
      'licensing-keys.json',
      Buffer.from(JSON.stringify({ keys: [rogue.publicKey] })),
    );
    const forged = await fake.issueLease(credentials.installationId, {}, rogue);
    const offlineClient = makeClient({ fetch: offline });
    expect(await offlineClient.verifyLease(forged)).toMatchObject({
      state: 'invalid',
      reason: 'licensing_keys_unavailable',
    });
    expect((await offlineClient.verifyLease()).state).toBe('invalid');
  });

  it('deactivates and forgets the cached lease', async () => {
    const { fake, client } = await setup();
    await client.activate(LICENCE);
    await client.deactivate();
    expect(await client.cachedLease()).toBeNull();
    expect(fake.activations.size).toBe(0);
    expect(await client.verifyLease()).toMatchObject({
      state: 'invalid',
      reason: 'no_lease',
    });
    // Deactivating again is tolerated (seat already released).
    await client.deactivate();
  });

  it('supports activation without device binding and with a caller-supplied device key', async () => {
    const { client } = await setup();
    const unbound = await client.activate(LICENCE, { deviceKey: null });
    expect(unbound.lease.signed.deviceKeyId).toBeNull();
    const { privateKey } = generateKeyPairSync('ed25519');
    const bound = await client.activate(LICENCE, { deviceKey: privateKey });
    expect(deviceKeyIds(rawPublicKey(createPublicKey(privateKey)))).toContain(
      bound.lease.signed.deviceKeyId,
    );
    expect((await client.verifyLease()).state).toBe('valid');
  });

  it('fails cleanly for unknown licences and unregistered installations', async () => {
    const { client, makeClient, dir } = await setup();
    await expect(client.activate('NOPE-NOPE-NOPE')).rejects.toBeInstanceOf(
      NexusRequestError,
    );
    const fresh = makeClient({
      trustStore: new FileTrustStore(join(dir, 'other')),
    });
    await expect(fresh.activate(LICENCE)).rejects.toMatchObject({
      code: 'not_registered',
    });
    expect(await fresh.verifyLease()).toMatchObject({
      state: 'invalid',
      reason: 'no_lease',
    });
  });

  it('rejects a lease from the server that does not verify', async () => {
    const { fake, client } = await setup();
    // Server signs leases with a key that is not in the signed licensing keys.
    (fake as unknown as { licensingSigner: InMemorySigner }).licensingSigner =
      InMemorySigner.generate();
    const error = await client.activate(LICENCE).then(
      () => null,
      (e: unknown) => e,
    );
    expect(error).toBeInstanceOf(NexusVerificationError);
    expect((error as NexusVerificationError).code).toBe('lease_invalid');
    expect(await client.cachedLease()).toBeNull();
  });
});

describe('evaluateLease (pure)', () => {
  it('evaluates windows with clock skew tolerance', async () => {
    const signer = InMemorySigner.generate();
    const fake = await FakeNexus.start();
    cleanups.push(() => fake.close());
    const installationId = '5d0f4b8e-9a4c-4b6f-8d77-0c6a1f2e3b4c';
    const lease = await fake.issueLease(
      installationId,
      { issuedAt: new Date(Date.now() + 60_000).toISOString() },
      signer,
    );
    const base = {
      keys: [signer.publicKey],
      product: 'studio-lite',
      installationId,
      deviceKeyIds: null,
    };
    expect(evaluateLease(lease, { ...base, now: new Date() }).state).toBe(
      'valid',
    );
    expect(
      evaluateLease(lease, { ...base, now: new Date(), clockSkewMs: 0 }).reason,
    ).toBe('not_yet_valid');
    expect(
      evaluateLease(lease, { ...base, keys: [], now: new Date() }).reason,
    ).toBe('no_trusted_keys');
    expect(evaluateLease(null, { ...base, now: new Date() }).reason).toBe(
      'malformed',
    );
  });
});
