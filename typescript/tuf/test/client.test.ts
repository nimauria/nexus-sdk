import { describe, expect, it } from 'vitest';
import {
  MemoryTrustStore,
  TufClient,
  TufError,
  verifyTarget,
  type MetadataSource,
  type TufErrorCode,
} from '../src/index.ts';
import {
  DAY,
  TestClock,
  TestRepository,
  sha256,
} from './helpers/repository.ts';

async function expectTufError(promise: Promise<unknown>, code: TufErrorCode) {
  const error = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(error, `expected TufError(${code})`).toBeInstanceOf(TufError);
  expect((error as TufError).code).toBe(code);
}

function client(
  repo: TestRepository,
  options: {
    store?: MemoryTrustStore;
    clock?: TestClock;
    source?: MetadataSource;
    bootstrap?: Buffer;
  } = {},
) {
  const store = options.store ?? new MemoryTrustStore();
  return {
    store,
    tuf: new TufClient({
      source: options.source ?? repo.source(),
      store,
      bootstrapRoot: options.bootstrap ?? repo.bootstrapRoot(),
      now: options.clock?.now,
    }),
  };
}

describe('TufClient refresh workflow', () => {
  it('performs an initial refresh from the bootstrap root and persists trusted metadata', async () => {
    const repo = await TestRepository.create();
    repo.addTarget('launcher/1.0.0/launcher.tar.gz', 'payload');
    await repo.publish();
    const { tuf, store } = client(repo);
    const targets = await tuf.refresh();
    expect(targets.version).toBe(2);
    expect(tuf.getTarget('launcher/1.0.0/launcher.tar.gz')).toEqual({
      length: 7,
      hashes: { sha256: sha256(Buffer.from('payload')) },
    });
    expect(tuf.getTarget('missing/1.0.0/x')).toBeNull();
    expect(tuf.getTarget('__proto__')).toBeNull();
    expect(tuf.getTarget('constructor')).toBeNull();
    expect([...store.files.keys()].sort()).toEqual([
      'snapshot',
      'targets',
      'timestamp',
    ]);
    expect(tuf.root.version).toBe(1);
  });

  it('requires a refresh before target lookups', async () => {
    const repo = await TestRepository.create();
    const { tuf } = client(repo);
    expect(() => tuf.getTarget('x')).toThrow(TufError);
    expect(() => tuf.root).toThrow(TufError);
    expect(tuf.offlineTargets()).toBeNull();
  });

  it('rejects a bootstrap root that is not self-signed', async () => {
    const repo = await TestRepository.create();
    const other = await TestRepository.create();
    // Root v1 of one repository carrying signatures from another repository's keys.
    const forged = JSON.parse(repo.bootstrapRoot().toString());
    forged.signatures = JSON.parse(other.bootstrapRoot().toString()).signatures;
    const { tuf } = client(repo, {
      bootstrap: Buffer.from(JSON.stringify(forged)),
    });
    await expectTufError(tuf.refresh(), 'bad_signature');
  });

  it('rejects malformed metadata without crashing', async () => {
    const repo = await TestRepository.create();
    for (const bad of [
      'not json',
      '{}',
      '{"signed":{"_type":"timestamp","version":0,"expires":"x"},"signatures":[]}',
      '{"signed":{"_type":"snapshot","version":1,"expires":"2030-01-01T00:00:00Z"},"signatures":[]}',
      '{"signed":{"_type":"timestamp","version":1,"expires":"2030-01-01T00:00:00Z"},"signatures":[{"keyid":1}]}',
    ]) {
      repo.timestamp = Buffer.from(bad);
      await expectTufError(client(repo).tuf.refresh(), 'malformed');
    }
  });

  it('rejects a root whose roles are missing', async () => {
    const repo = await TestRepository.create();
    const root = repo.rootMetadata(2) as unknown as Record<string, unknown>;
    const roles = { ...(root.roles as Record<string, unknown>) };
    delete roles.timestamp;
    await repo.publishRoot({ root: { ...root, roles } as never });
    await expectTufError(client(repo).tuf.refresh(), 'malformed');
  });

  describe('root rotation', () => {
    it('follows a v1 → v2 → v3 chain including a root key rotation', async () => {
      const repo = await TestRepository.create();
      await repo.publishRoot(); // v2, same keys
      const oldRoot = repo.rotate('root', 3, 2);
      await repo.publishRoot({ previousSigners: oldRoot }); // v3 signed by old (1/1) and new (2/3+)
      const { tuf, store } = client(repo);
      await tuf.refresh();
      expect(tuf.root.version).toBe(3);
      expect(tuf.root.roles.root.threshold).toBe(2);
      expect(
        Buffer.from((await store.load('root'))!).equals(repo.roots.get(3)!),
      ).toBe(true);
      // A further rotation using the new 2-of-3 root.
      const v3Signers = repo.rotate('root', 1, 1);
      await repo.publishRoot({ previousSigners: v3Signers.slice(0, 2) });
      await tuf.refresh();
      expect(tuf.root.version).toBe(4);
    });

    it('rejects a new root signed only by the new keys', async () => {
      const repo = await TestRepository.create();
      repo.rotate('root');
      await repo.publishRoot({ signers: repo.roles.root.signers });
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');
    });

    it('rejects a new root signed only by the old keys', async () => {
      const repo = await TestRepository.create();
      const old = repo.rotate('root');
      await repo.publishRoot({ signers: old });
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');
    });

    it('requires the previous threshold, not just one previous key', async () => {
      const repo = await TestRepository.create({
        keysPerRole: { root: 3 },
        thresholds: { root: 2 },
      });
      const old = repo.rotate('root');
      await repo.publishRoot({
        signers: [old[0]!, ...repo.roles.root.signers],
      });
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');
    });

    it('rejects a root file whose version does not match its name', async () => {
      const repo = await TestRepository.create();
      await repo.publishRoot(); // v2
      await repo.publishRoot(); // v3
      repo.roots.set(2, repo.roots.get(3)!);
      repo.roots.delete(3);
      await expectTufError(client(repo).tuf.refresh(), 'version_mismatch');
    });

    it('rejects an expired final root (freeze attack on root)', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      clock.advance(366 * DAY);
      await expectTufError(client(repo, { clock }).tuf.refresh(), 'expired');
    });

    it('accepts an intermediate expired root when the newest root is current', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      clock.advance(400 * DAY); // root v1 has expired
      await repo.publishRoot();
      await repo.publish();
      const { tuf } = client(repo, { clock });
      await tuf.refresh();
      expect(tuf.root.version).toBe(2);
    });

    it('limits the number of root rotations per refresh', async () => {
      const repo = await TestRepository.create();
      for (let i = 0; i < 5; i++) await repo.publishRoot();
      const store = new MemoryTrustStore();
      const tuf = new TufClient({
        source: repo.source(),
        store,
        bootstrapRoot: repo.bootstrapRoot(),
        maxRootRotations: 2,
      });
      await tuf.refresh();
      expect(tuf.root.version).toBe(3);
      await tuf.refresh();
      expect(tuf.root.version).toBe(5);
    });
  });

  describe('fast-forward recovery', () => {
    it('recovers from a fast-forwarded timestamp after the timestamp key is rotated', async () => {
      const repo = await TestRepository.create();
      const { tuf } = client(repo);
      await tuf.refresh();
      // An attacker with the timestamp key publishes version 1000.
      const legit = repo.timestamp;
      repo.timestamp = await repo.signTimestamp(
        1000,
        repo.expires('timestamp'),
        repo.snapshots.get(1)!,
        1,
      );
      await tuf.refresh();
      // The repository restores the legitimate timestamp: rejected as rollback while the key is unchanged.
      repo.timestamp = legit;
      await expectTufError(tuf.refresh(), 'rollback');
      // Rotating the timestamp key lets clients forget the fast-forwarded version.
      repo.rotate('timestamp');
      await repo.publishRoot();
      await repo.publishTimestamp();
      await tuf.refresh();
      expect(repo.version.timestamp).toBe(2);
    });

    it('recovers from a fast-forwarded snapshot after the snapshot key is rotated', async () => {
      const repo = await TestRepository.create();
      const { tuf } = client(repo);
      await tuf.refresh();
      // Attacker holding snapshot + timestamp keys pins snapshot version 500.
      const fake = await repo.signSnapshot(500, repo.expires('snapshot'), {
        'targets.json': { version: 1 },
      });
      repo.snapshots.set(500, fake);
      repo.timestamp = await repo.signTimestamp(
        50,
        repo.expires('timestamp'),
        fake,
        500,
      );
      await tuf.refresh();
      repo.rotate('snapshot');
      repo.rotate('timestamp');
      await repo.publishRoot();
      await repo.publishSnapshot();
      await tuf.refresh();
      expect(tuf.root.version).toBe(2);
    });
  });

  describe('rollback attacks', () => {
    it('rejects a timestamp whose version decreased', async () => {
      const repo = await TestRepository.create();
      const old = repo.timestamp;
      await repo.publishTimestamp();
      const { tuf } = client(repo);
      await tuf.refresh();
      repo.timestamp = old;
      await expectTufError(tuf.refresh(), 'rollback');
    });

    it('rejects a newer timestamp that references an older snapshot', async () => {
      const repo = await TestRepository.create();
      await repo.publishSnapshot(); // snapshot v2, timestamp v2
      const { tuf } = client(repo);
      await tuf.refresh();
      repo.timestamp = await repo.signTimestamp(
        10,
        repo.expires('timestamp'),
        repo.snapshots.get(1)!,
        1,
      );
      await expectTufError(tuf.refresh(), 'rollback');
    });

    it('rejects a snapshot that lowers the targets version', async () => {
      const repo = await TestRepository.create();
      await repo.publish(); // targets v2
      const { tuf } = client(repo);
      await tuf.refresh();
      const snapshot = await repo.signSnapshot(10, repo.expires('snapshot'), {
        'targets.json': { version: 1 },
      });
      repo.snapshots.set(10, snapshot);
      repo.timestamp = await repo.signTimestamp(
        10,
        repo.expires('timestamp'),
        snapshot,
        10,
      );
      await expectTufError(tuf.refresh(), 'rollback');
    });

    it('rejects a snapshot that drops previously listed metadata', async () => {
      const repo = await TestRepository.create();
      const { tuf } = client(repo);
      await tuf.refresh();
      const snapshot = await repo.signSnapshot(10, repo.expires('snapshot'), {
        'other.json': { version: 1 },
      });
      repo.snapshots.set(10, snapshot);
      repo.timestamp = await repo.signTimestamp(
        10,
        repo.expires('timestamp'),
        snapshot,
        10,
      );
      await expectTufError(tuf.refresh(), 'rollback');
    });

    it('keeps rollback protection across client restarts', async () => {
      const repo = await TestRepository.create();
      const old = repo.timestamp;
      await repo.publish();
      await repo.publish();
      const store = new MemoryTrustStore();
      await client(repo, { store }).tuf.refresh();
      repo.timestamp = old;
      // A brand new client instance (process restart) sharing the persisted store.
      await expectTufError(client(repo, { store }).tuf.refresh(), 'rollback');
    });

    it('accepts an equal timestamp version without replacing trusted state', async () => {
      const repo = await TestRepository.create();
      const { tuf, store } = client(repo);
      await tuf.refresh();
      const before = await store.load('timestamp');
      await tuf.refresh();
      expect(
        Buffer.from((await store.load('timestamp'))!).equals(
          Buffer.from(before!),
        ),
      ).toBe(true);
    });
  });

  describe('freeze attacks', () => {
    it('rejects an expired timestamp', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      const { tuf } = client(repo, { clock });
      await tuf.refresh();
      clock.advance(DAY + 1000); // the mirror keeps serving yesterday's timestamp
      await expectTufError(tuf.refresh(), 'expired');
    });

    it('rejects an expired snapshot', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      await repo.publish({
        expires: { snapshot: new Date(clock.time - 1000) },
      });
      await expectTufError(client(repo, { clock }).tuf.refresh(), 'expired');
    });

    it('rejects expired targets, including previously trusted targets', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      repo.expiryDays.targets = 2;
      await repo.publish();
      const { tuf } = client(repo, { clock });
      await tuf.refresh();
      clock.advance(3 * DAY);
      await repo.publishSnapshot(); // fresh snapshot/timestamp, same (now expired) targets
      await expectTufError(tuf.refresh(), 'expired');
      // A fresh client downloading those targets is rejected as well.
      await expectTufError(client(repo, { clock }).tuf.refresh(), 'expired');
    });
  });

  describe('mix-and-match and integrity', () => {
    it('rejects targets whose version differs from the snapshot', async () => {
      const repo = await TestRepository.create();
      await repo.publish(); // targets v2
      repo.targetsFiles.set(2, repo.targetsFiles.get(1)!);
      await expectTufError(client(repo).tuf.refresh(), 'version_mismatch');
    });

    it('rejects a snapshot file that does not match the timestamp hash or length', async () => {
      const repo = await TestRepository.create();
      const original = repo.snapshots.get(1)!;
      repo.snapshots.set(1, Buffer.concat([original, Buffer.from(' ')]));
      await expectTufError(client(repo).tuf.refresh(), 'length_mismatch');
      const altered = Buffer.from(
        original
          .toString()
          .replace('"spec_version":"1.0.31"', '"spec_version":"1.0.32"'),
      );
      expect(altered.length).toBe(original.length);
      repo.snapshots.set(1, altered);
      await expectTufError(client(repo).tuf.refresh(), 'hash_mismatch');
    });

    it('serves a snapshot of another version: rejected by hash before parsing', async () => {
      const repo = await TestRepository.create();
      await repo.publishSnapshot();
      // Same length (single-digit versions), different bytes.
      expect(repo.snapshots.get(2)!.length).toBe(repo.snapshots.get(1)!.length);
      repo.snapshots.set(2, repo.snapshots.get(1)!);
      await expectTufError(client(repo).tuf.refresh(), 'hash_mismatch');
    });

    it('rejects targets that do not match the snapshot hash or length', async () => {
      const repo = await TestRepository.create({ snapshotHashes: true });
      repo.addTarget('a/1.0.0/a.bin', 'a');
      await repo.publish();
      const original = repo.targetsFiles.get(2)!;
      repo.targetsFiles.set(2, Buffer.concat([original, Buffer.from('\n')]));
      await expectTufError(client(repo).tuf.refresh(), 'length_mismatch');
      const altered = Buffer.from(
        original
          .toString()
          .replace('"spec_version":"1.0.31"', '"spec_version":"1.0.32"'),
      );
      repo.targetsFiles.set(2, altered);
      await expectTufError(client(repo).tuf.refresh(), 'hash_mismatch');
    });

    it('rejects metadata signed by keys not trusted for the role', async () => {
      const repo = await TestRepository.create();
      const intruder = (await TestRepository.create()).roles;
      repo.timestamp = await repo.signTimestamp(
        5,
        repo.expires('timestamp'),
        repo.snapshots.get(1)!,
        1,
        intruder.timestamp.signers,
      );
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');

      const repo2 = await TestRepository.create();
      const snapshot = await repo2.signSnapshot(
        2,
        repo2.expires('snapshot'),
        { 'targets.json': { version: 1 } },
        intruder.snapshot.signers,
      );
      repo2.snapshots.set(2, snapshot);
      repo2.timestamp = await repo2.signTimestamp(
        2,
        repo2.expires('timestamp'),
        snapshot,
        2,
      );
      await expectTufError(client(repo2).tuf.refresh(), 'bad_signature');

      const repo3 = await TestRepository.create();
      repo3.targetsFiles.set(
        1,
        await repo3.signTargets(
          1,
          repo3.expires('targets'),
          {},
          intruder.targets.signers,
        ),
      );
      await expectTufError(client(repo3).tuf.refresh(), 'bad_signature');
    });

    it('rejects tampered targets content even when the length is unchanged (no snapshot hashes)', async () => {
      const repo = await TestRepository.create();
      repo.addTarget('a/1.0.0/a.bin', 'aaaa');
      await repo.publish();
      const evil = repo.targetsFiles
        .get(2)!
        .toString()
        .replace(sha256(Buffer.from('aaaa')), sha256(Buffer.from('bbbb')));
      repo.targetsFiles.set(2, Buffer.from(evil));
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');
    });

    it('re-verifies stored targets after the targets key is rotated', async () => {
      const repo = await TestRepository.create();
      const { tuf } = client(repo);
      await tuf.refresh();
      // Targets key rotated (e.g. after a compromise) but targets not yet re-signed:
      // the old targets metadata must no longer be trusted.
      repo.rotate('targets');
      await repo.publishRoot();
      await repo.publishTimestamp();
      await expectTufError(tuf.refresh(), 'bad_signature');
      // Once re-signed with the new key, the client recovers.
      await repo.publish();
      await tuf.refresh();
      expect(tuf.targets?.version).toBe(2);
    });

    it('enforces metadata size limits', async () => {
      const repo = await TestRepository.create();
      repo.timestamp = Buffer.alloc(17 * 1024, 0x20);
      await expectTufError(client(repo).tuf.refresh(), 'too_large');
      const repo2 = await TestRepository.create();
      repo2.roots.set(2, Buffer.alloc(513 * 1024, 0x20));
      await expectTufError(client(repo2).tuf.refresh(), 'too_large');
    });

    it('enforces a threshold above one for the targets role', async () => {
      const repo = await TestRepository.create({
        keysPerRole: { targets: 3 },
        thresholds: { targets: 2 },
      });
      await client(repo).tuf.refresh();
      repo.targetsFiles.set(
        1,
        await repo.signTargets(
          1,
          repo.expires('targets'),
          {},
          repo.roles.targets.signers.slice(0, 1),
        ),
      );
      await expectTufError(client(repo).tuf.refresh(), 'bad_signature');
    });
  });

  describe('persistence and offline use', () => {
    it('restores rotated roots from the store and never moves behind the bootstrap', async () => {
      const repo = await TestRepository.create();
      await repo.publishRoot();
      await repo.publishRoot();
      const store = new MemoryTrustStore();
      await client(repo, { store }).tuf.refresh();
      const offline: MetadataSource = {
        fetchRoot: async () => {
          throw new Error('offline');
        },
        fetchTimestamp: async () => {
          throw new Error('offline');
        },
        fetchSnapshot: async () => {
          throw new Error('offline');
        },
        fetchTargets: async () => {
          throw new Error('offline');
        },
      };
      const restarted = client(repo, { store, source: offline }).tuf;
      await restarted.load();
      expect(restarted.root.version).toBe(3);
      // A product shipping root v3 as bootstrap ignores an older stored root.
      const old = new MemoryTrustStore();
      await old.save('root', repo.roots.get(2)!);
      const newer = client(repo, {
        store: old,
        source: offline,
        bootstrap: repo.roots.get(3)!,
      }).tuf;
      await newer.load();
      expect(newer.root.version).toBe(3);
    });

    it('discards corrupt or forged stored metadata', async () => {
      const repo = await TestRepository.create();
      const store = new MemoryTrustStore();
      await store.save('root', Buffer.from('garbage'));
      const other = await TestRepository.create();
      await store.save('timestamp', other.timestamp);
      await store.save('targets', Buffer.from('{"broken":'));
      const { tuf } = client(repo, { store });
      await tuf.load();
      expect(store.files.has('root')).toBe(false);
      expect(store.files.has('timestamp')).toBe(false);
      expect(store.files.has('targets')).toBe(false);
      await tuf.refresh();
      expect(tuf.targets?.version).toBe(1);
    });

    it('exposes offline targets with an expiry flag', async () => {
      const clock = new TestClock();
      const repo = await TestRepository.create({ now: clock.now });
      repo.addTarget('app/1.0.0/app.tar.gz', 'app');
      await repo.publish();
      const store = new MemoryTrustStore();
      await client(repo, { store, clock }).tuf.refresh();
      const offline = client(repo, { store, clock }).tuf;
      await offline.load();
      expect(offline.offlineTargets()?.expired).toBe(false);
      expect(
        offline.offlineTargets()?.targets.targets['app/1.0.0/app.tar.gz']
          ?.length,
      ).toBe(3);
      clock.advance(91 * DAY);
      expect(offline.offlineTargets()?.expired).toBe(true);
    });
  });
});

describe('verifyTarget', () => {
  const content = Buffer.from('artifact bytes');
  const target = {
    length: content.length,
    hashes: { sha256: sha256(content) },
  };

  it('accepts matching bytes (hash case-insensitive on the actual side)', () => {
    expect(() =>
      verifyTarget(target, { length: content.length, sha256: sha256(content) }),
    ).not.toThrow();
    expect(() =>
      verifyTarget(target, {
        length: content.length,
        sha256: sha256(content).toUpperCase(),
      }),
    ).not.toThrow();
  });

  it('rejects length and hash mismatches', () => {
    expect(() =>
      verifyTarget(target, {
        length: content.length + 1,
        sha256: sha256(content),
      }),
    ).toThrow(expect.objectContaining({ code: 'length_mismatch' }));
    expect(() =>
      verifyTarget(target, {
        length: content.length,
        sha256: sha256(Buffer.from('other bytes!!!')),
      }),
    ).toThrow(expect.objectContaining({ code: 'hash_mismatch' }));
    expect(() =>
      verifyTarget(target, { length: content.length, sha256: 'abc' }),
    ).toThrow(expect.objectContaining({ code: 'hash_mismatch' }));
  });
});
