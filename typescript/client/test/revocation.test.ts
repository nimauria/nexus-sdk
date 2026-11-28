import { InMemorySigner } from '@nimauria/nexus-tuf';
import { afterEach, describe, expect, it } from 'vitest';
import {
  MemoryStateStore,
  NexusClient,
  NexusUnavailableError,
  type FetchLike,
} from '../src/index.ts';
import { FakeNexus } from './helpers/fake-nexus.ts';

/**
 * Server-side key revocation reaching the client: a revoked api key or
 * licensing key leaves the signed key set, and the client stops trusting it
 * with its next metadata refresh, and at the latest once its key set is
 * older than `metadataMaxAgeMs`.
 */

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

const HOUR = 3600_000;
const LICENCE = 'stud-ab12-cd34-ef56';
const platform = { os: 'linux', arch: 'x64' } as const;
const offline: FetchLike = async () => {
  throw new TypeError('fetch failed: network is down');
};

function testClock() {
  let t = Date.now();
  return {
    now: () => new Date(t),
    advance(ms: number) {
      t += ms;
    },
  };
}

type ClientOptions = Partial<ConstructorParameters<typeof NexusClient>[0]>;

async function start(clock: ReturnType<typeof testClock>) {
  const fake = await FakeNexus.start({ now: clock.now });
  cleanups.push(() => fake.close());
  const store = new MemoryStateStore();
  const make = (options: ClientOptions = {}) =>
    new NexusClient({
      baseUrl: fake.baseUrl,
      product: fake.product,
      bootstrapRoot: fake.bootstrapRoot(),
      trustStore: store,
      now: clock.now,
      timeoutMs: 5000,
      ...options,
    });
  const metadataRequests = () =>
    fake.requests.filter((r) => r.path.endsWith('/tuf/timestamp.json')).length;
  return { fake, store, make, metadataRequests };
}

const check = (client: NexusClient, installedVersion: string) =>
  client.checkForUpdate({
    component: 'studio',
    installedVersion,
    channel: 'stable',
    platform,
  });

/** A licensed product whose responses are signed with api key B (A is the other trusted key). */
async function lockdown(clock = testClock()) {
  const env = await start(clock);
  const a = InMemorySigner.generate();
  const b = InMemorySigner.generate();
  await env.fake.publishApiKeys([a.publicKey, b.publicKey], 1);
  await env.fake.publishRelease({
    component: 'studio',
    version: '1.0.0',
    content: Buffer.from('studio 1.0.0'),
  });
  env.fake.apiSigner = b;
  return { ...env, clock, a, b };
}

describe('api key revocation (A5)', () => {
  it('re-syncs nexus/api-keys.json on the next metadata refresh after the targets change', async () => {
    const { fake, make, a, b } = await lockdown();
    const client = make();
    expect((await check(client, '0.9.0')).status).toBe('update_available');

    // B is revoked: the server re-publishes the signed key set without it.
    await fake.publishApiKeys([a.publicKey], 2);
    // A normal update check (answered with the active key) refreshes the metadata.
    fake.apiSigner = a;
    expect((await check(client, '0.9.0')).status).toBe('update_available');

    // From now on a response signed with the revoked key is discarded.
    fake.apiSigner = b;
    await expect(check(client, '0.9.0')).rejects.toMatchObject({
      code: 'response_signature_invalid',
    });
    await expect(check(make(), '0.9.0')).rejects.toMatchObject({
      code: 'response_signature_invalid',
    }); // after a restart too
    fake.apiSigner = a;
    expect((await check(client, '0.9.0')).status).toBe('update_available');
  });

  it('re-syncs a key set older than metadataMaxAgeMs (default 1 hour) before trusting a response', async () => {
    const { fake, make, clock, metadataRequests, a } = await lockdown();
    const client = make(); // responses are signed with b, which is revoked next
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
    await fake.publishApiKeys([a.publicKey], 2);

    // Within the bound an up-to-date answer needs no metadata, and B is still in the cached set.
    const before = metadataRequests();
    clock.advance(HOUR - 60_000);
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
    expect(metadataRequests()).toBe(before);

    // Past the bound the key set is re-synced first: B is no longer trusted.
    clock.advance(2 * 60_000);
    await expect(check(client, '1.0.0')).rejects.toMatchObject({
      code: 'response_signature_invalid',
    });
    expect(metadataRequests()).toBe(before + 1);
    fake.apiSigner = a;
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
    expect(metadataRequests()).toBe(before + 1);
  });

  it('honours a configured metadataMaxAgeMs and persists the sync time across restarts', async () => {
    const { fake, make, clock, metadataRequests, a } = await lockdown();
    fake.apiSigner = a;
    expect((await check(make(), '1.0.0')).status).toBe('up_to_date');
    const before = metadataRequests();
    const restarted = make({ metadataMaxAgeMs: 10 * 60_000 });
    clock.advance(5 * 60_000);
    expect((await check(restarted, '1.0.0')).status).toBe('up_to_date');
    expect(metadataRequests()).toBe(before);
    clock.advance(6 * 60_000);
    expect((await check(restarted, '1.0.0')).status).toBe('up_to_date');
    expect(metadataRequests()).toBe(before + 1);

    for (const metadataMaxAgeMs of [-1, Number.NaN, Infinity, 8 * 24 * HOUR])
      expect(() => make({ metadataMaxAgeMs })).toThrow(TypeError);
  });

  it('discards a response instead of trusting a stale key set when the metadata cannot be refreshed', async () => {
    const { make, clock } = await lockdown();
    let blockMetadata = false;
    const client = make({
      fetch: async (input, init) => {
        if (blockMetadata && String(input).includes('/tuf/'))
          throw new TypeError('fetch failed: metadata blocked');
        return fetch(input, init);
      },
    });
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
    blockMetadata = true;
    expect((await check(client, '1.0.0')).status).toBe('up_to_date'); // fresh set
    clock.advance(2 * HOUR);
    await expect(check(client, '1.0.0')).rejects.toBeInstanceOf(
      NexusUnavailableError,
    );
    blockMetadata = false;
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
  });

  it('leaves free products unaffected: no key sets, no extra metadata requests', async () => {
    const clock = testClock();
    const { fake, store, make, metadataRequests } = await start(clock);
    await fake.publishLicensingKeys(); // published for every product
    await fake.publishRelease({
      component: 'studio',
      version: '1.0.0',
      content: Buffer.from('studio 1.0.0'),
    });
    const client = make();
    expect((await check(client, '0.9.0')).status).toBe('update_available');
    const before = metadataRequests();
    clock.advance(3 * HOUR);
    expect((await check(client, '1.0.0')).status).toBe('up_to_date');
    expect(metadataRequests()).toBe(before);
    expect(
      fake.requests.some((r) => r.path.endsWith('/licensing-keys.json')),
    ).toBe(false);
    expect([...store.state.keys()].sort()).toEqual(['time.json']);
  });
});

describe('licensing key revocation', () => {
  async function licensed(clock = testClock()) {
    const env = await start(clock);
    const k1 = env.fake.licensingSigner;
    await env.fake.publishLicensingKeys([k1.publicKey]);
    env.fake.addLicence(LICENCE);
    const client = env.make();
    const credentials = await client.register({
      channel: 'stable',
      platform,
      version: '1.0.0',
    });
    await client.activate(LICENCE);
    const k2 = InMemorySigner.generate();
    /** The server signs leases with this key from now on. */
    const signWith = (signer: InMemorySigner) =>
      ((
        env.fake as unknown as { licensingSigner: InMemorySigner }
      ).licensingSigner = signer);
    const leaseRequests = () =>
      env.fake.requests.filter((r) => r.path === '/api/licensing/v1/lease')
        .length;
    return {
      ...env,
      clock,
      client,
      credentials,
      k1,
      k2,
      signWith,
      leaseRequests,
    };
  }

  it('drops a revoked key with the next metadata refresh: the cached lease stops verifying offline', async () => {
    const { fake, make, client, credentials, k1, k2, signWith, leaseRequests } =
      await licensed();
    const offlineCheck = () =>
      client.verifyLease(undefined, undefined, { allowNetwork: false });
    expect((await client.cachedLease())!.signatures[0]!.keyid).toBe(k1.keyid);

    // Rotation: both keys are trusted, the cached lease keeps verifying.
    await fake.publishLicensingKeys([k1.publicKey, k2.publicKey]);
    signWith(k2);
    await client.refreshMetadata();
    expect((await offlineCheck()).state).toBe('valid');

    // Revocation of k1. Until the client refreshes it cannot know.
    await fake.publishLicensingKeys([k2.publicKey]);
    expect((await offlineCheck()).state).toBe('valid');
    await client.refreshMetadata(); // a normal refresh, no refreshLicensingKeys()
    const revoked = {
      state: 'invalid',
      reason: 'signing_key_revoked',
      lease: null,
    };
    expect(await offlineCheck()).toEqual(revoked);
    // Persisted: an offline restart reports the same.
    expect(await make({ fetch: offline }).verifyLease()).toEqual(revoked);
    // A lease forged now with the revoked key is refused; an unrelated key stays bad_signature.
    const forged = await fake.issueLease(
      credentials.installationId,
      { validUntil: '2099-01-01T00:00:00.000Z' },
      k1,
    );
    expect(
      await client.verifyLease(forged, undefined, { allowNetwork: false }),
    ).toEqual(revoked);
    const rogue = await fake.issueLease(
      credentials.installationId,
      {},
      InMemorySigner.generate(),
    );
    expect(
      (await client.verifyLease(rogue, undefined, { allowNetwork: false }))
        .reason,
    ).toBe('bad_signature');

    // Online, the client renews the lease by itself: signed by the active key.
    const before = leaseRequests();
    expect(await client.verifyLease()).toMatchObject({
      state: 'valid',
      reason: null,
    });
    expect(leaseRequests()).toBe(before + 1);
    expect((await client.cachedLease())!.signatures[0]!.keyid).toBe(k2.keyid);
  });

  it('never fails open when the renewal is impossible, and tries it once per lease', async () => {
    const { fake, make, client, k1, k2, signWith, leaseRequests } =
      await licensed();
    await fake.publishLicensingKeys([k2.publicKey]);
    await client.refreshMetadata();

    // The server still signs with the revoked key: the renewed lease is refused, not stored.
    const cached = await client.cachedLease();
    const before = leaseRequests();
    expect(await client.verifyLease()).toMatchObject({
      state: 'invalid',
      reason: 'signing_key_revoked',
    });
    expect(await client.verifyLease()).toMatchObject({
      state: 'invalid',
      reason: 'signing_key_revoked',
    });
    expect(leaseRequests()).toBe(before + 1);
    expect(await client.cachedLease()).toEqual(cached);
    expect(cached!.signatures[0]!.keyid).toBe(k1.keyid);

    // Nexus unreachable: still invalid.
    fake.mode = 'http503';
    expect(await make().verifyLease()).toMatchObject({
      state: 'invalid',
      reason: 'signing_key_revoked',
    });

    // Back online with the active key: a fresh client instance renews it.
    fake.mode = 'up';
    signWith(k2);
    expect((await make().verifyLease()).state).toBe('valid');
  });

  it('verifyLease re-syncs a licensing key set older than metadataMaxAgeMs when online', async () => {
    const { fake, make, client, clock, k2, signWith, leaseRequests } =
      await licensed();
    await fake.publishLicensingKeys([k2.publicKey]);
    signWith(k2);

    // Within the bound the last verified set applies (no metadata request).
    expect((await client.verifyLease()).state).toBe('valid');
    clock.advance(HOUR + 1000);
    // Offline the client cannot learn of the revocation: existing offline rules.
    expect((await make({ fetch: offline }).verifyLease()).state).toBe('valid');
    // Online it re-syncs the key set, finds the lease's key revoked and renews the lease.
    const before = leaseRequests();
    expect((await client.verifyLease()).state).toBe('valid');
    expect(leaseRequests()).toBe(before + 1);
    expect((await client.cachedLease())!.signatures[0]!.keyid).toBe(k2.keyid);
  });
});
