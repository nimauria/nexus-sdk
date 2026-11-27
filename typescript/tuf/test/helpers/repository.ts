import { createHash } from 'node:crypto';
import {
  InMemorySigner,
  buildRoot,
  buildSnapshot,
  buildTargets,
  buildTimestamp,
  serializeEnvelope,
  signEnvelope,
  topLevelRoles,
  type MetadataSource,
  type MetaFile,
  type RootMetadata,
  type Signer,
  type SnapshotMetadata,
  type TargetFile,
  type TopLevelRole,
} from '../../src/index.ts';

export const DAY = 86_400_000;

export function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export interface RoleConfig {
  signers: Signer[];
  threshold: number;
}

export interface RepositoryOptions {
  /** Clock used for expiry computation (defaults to the real clock). */
  now?: () => Date;
  /** Number of keys per role (threshold 1 unless overridden). */
  keysPerRole?: Partial<Record<TopLevelRole, number>>;
  thresholds?: Partial<Record<TopLevelRole, number>>;
  /** Include length + sha256 for targets.json inside snapshot metadata. */
  snapshotHashes?: boolean;
}

/**
 * A complete TUF repository built only with the production builders from
 * `@nimauria/nexus-tuf`. Metadata is held as published bytes so tests can
 * tamper with exactly what a client downloads.
 */
export class TestRepository {
  readonly now: () => Date;
  readonly roles: Record<TopLevelRole, RoleConfig>;
  readonly roots = new Map<number, Buffer>();
  readonly snapshots = new Map<number, Buffer>();
  readonly targetsFiles = new Map<number, Buffer>();
  timestamp: Buffer = Buffer.alloc(0);
  targets: Record<string, TargetFile> = {};
  readonly blobs = new Map<string, Buffer>();
  snapshotHashes: boolean;
  version = { root: 0, timestamp: 0, snapshot: 0, targets: 0 };
  expiryDays: Record<TopLevelRole, number> = {
    root: 365,
    targets: 90,
    snapshot: 7,
    timestamp: 1,
  };
  /** Counts metadata requests per name (e.g. "timestamp.json"). */
  readonly requests = new Map<string, number>();

  constructor(options: RepositoryOptions = {}) {
    this.now = options.now ?? (() => new Date());
    this.snapshotHashes = options.snapshotHashes ?? false;
    const roles = {} as Record<TopLevelRole, RoleConfig>;
    for (const role of topLevelRoles) {
      const count = options.keysPerRole?.[role] ?? 1;
      roles[role] = {
        signers: Array.from({ length: count }, () => InMemorySigner.generate()),
        threshold: options.thresholds?.[role] ?? 1,
      };
    }
    this.roles = roles;
  }

  static async create(
    options: RepositoryOptions = {},
  ): Promise<TestRepository> {
    const repo = new TestRepository(options);
    await repo.publishRoot();
    await repo.publish();
    return repo;
  }

  expires(role: TopLevelRole, days = this.expiryDays[role]): Date {
    return new Date(this.now().getTime() + days * DAY);
  }

  rootMetadata(version: number): RootMetadata {
    return buildRoot({
      version,
      expires: this.expires('root'),
      roles: {
        root: {
          keys: this.roles.root.signers.map((s) => s.publicKey),
          threshold: this.roles.root.threshold,
        },
        targets: {
          keys: this.roles.targets.signers.map((s) => s.publicKey),
          threshold: this.roles.targets.threshold,
        },
        snapshot: {
          keys: this.roles.snapshot.signers.map((s) => s.publicKey),
          threshold: this.roles.snapshot.threshold,
        },
        timestamp: {
          keys: this.roles.timestamp.signers.map((s) => s.publicKey),
          threshold: this.roles.timestamp.threshold,
        },
      },
    });
  }

  /**
   * Publishes the next root version. `signers` defaults to the previous root
   * keys plus the current root keys (the dual-threshold rule).
   */
  async publishRoot(
    options: {
      signers?: Signer[];
      previousSigners?: Signer[];
      root?: RootMetadata;
    } = {},
  ) {
    const version = this.version.root + 1;
    const root = options.root ?? this.rootMetadata(version);
    const signers = options.signers ?? [
      ...(options.previousSigners ?? []),
      ...this.roles.root.signers,
    ];
    const bytes = serializeEnvelope(await signEnvelope(root, signers));
    this.roots.set(version, bytes);
    this.version.root = version;
    return bytes;
  }

  /** Rotates the keys of a role; publish a new root afterwards. Returns the old signers. */
  rotate(role: TopLevelRole, count = 1, threshold = 1): Signer[] {
    const previous = this.roles[role].signers;
    this.roles[role] = {
      signers: Array.from({ length: count }, () => InMemorySigner.generate()),
      threshold,
    };
    return previous;
  }

  addTarget(
    path: string,
    content: Buffer | string,
    custom?: Record<string, unknown>,
  ): TargetFile {
    const bytes = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const digest = sha256(bytes);
    const target: TargetFile = {
      length: bytes.length,
      hashes: { sha256: digest },
      ...(custom ? { custom } : {}),
    };
    this.targets[path] = target;
    this.blobs.set(digest, bytes);
    return target;
  }

  async signTargets(
    version: number,
    expires: Date,
    targets = this.targets,
    signers = this.roles.targets.signers,
  ) {
    return serializeEnvelope(
      await signEnvelope(buildTargets(version, expires, targets), signers),
    );
  }

  async signSnapshot(
    version: number,
    expires: Date,
    meta: Record<string, MetaFile>,
    signers = this.roles.snapshot.signers,
  ) {
    const snapshot: SnapshotMetadata = {
      ...buildSnapshot(version, expires, 1),
      meta,
    };
    return serializeEnvelope(await signEnvelope(snapshot, signers));
  }

  async signTimestamp(
    version: number,
    expires: Date,
    snapshot: Buffer,
    snapshotVersion: number,
    signers = this.roles.timestamp.signers,
  ) {
    const timestamp = buildTimestamp(
      version,
      expires,
      { version: snapshotVersion, bytes: snapshot },
      sha256,
    );
    return serializeEnvelope(await signEnvelope(timestamp, signers));
  }

  /** Publishes new targets, snapshot and timestamp versions. */
  async publish(
    options: { expires?: Partial<Record<TopLevelRole, Date>> } = {},
  ) {
    this.version.targets += 1;
    const targets = await this.signTargets(
      this.version.targets,
      options.expires?.targets ?? this.expires('targets'),
    );
    this.targetsFiles.set(this.version.targets, targets);
    await this.publishSnapshot(options);
  }

  /** Publishes a new snapshot + timestamp for the current targets version. */
  async publishSnapshot(
    options: { expires?: Partial<Record<TopLevelRole, Date>> } = {},
  ) {
    this.version.snapshot += 1;
    const targets = this.targetsFiles.get(this.version.targets)!;
    const meta: MetaFile = this.snapshotHashes
      ? {
          version: this.version.targets,
          length: targets.length,
          hashes: { sha256: sha256(targets) },
        }
      : { version: this.version.targets };
    const snapshot = await this.signSnapshot(
      this.version.snapshot,
      options.expires?.snapshot ?? this.expires('snapshot'),
      { 'targets.json': meta },
    );
    this.snapshots.set(this.version.snapshot, snapshot);
    await this.publishTimestamp(options);
  }

  async publishTimestamp(
    options: { expires?: Partial<Record<TopLevelRole, Date>> } = {},
  ) {
    this.version.timestamp += 1;
    const snapshot = this.snapshots.get(this.version.snapshot)!;
    this.timestamp = await this.signTimestamp(
      this.version.timestamp,
      options.expires?.timestamp ?? this.expires('timestamp'),
      snapshot,
      this.version.snapshot,
    );
  }

  /** Bytes a product ships as its trust anchor. */
  bootstrapRoot(version = 1): Buffer {
    return this.roots.get(version)!;
  }

  #count(name: string) {
    this.requests.set(name, (this.requests.get(name) ?? 0) + 1);
  }

  /** Raw metadata by consistent-snapshot file name, or null. */
  metadataFile(name: string): Buffer | null {
    const match = /^(?:(\d+)\.)?(root|timestamp|snapshot|targets)\.json$/.exec(
      name,
    );
    if (!match) return null;
    const version = match[1] === undefined ? null : Number(match[1]);
    switch (match[2]) {
      case 'root':
        return version === null
          ? (this.roots.get(this.version.root) ?? null)
          : (this.roots.get(version) ?? null);
      case 'timestamp':
        return version === null ? this.timestamp : null;
      case 'snapshot':
        return version === null ? null : (this.snapshots.get(version) ?? null);
      case 'targets':
        return version === null
          ? null
          : (this.targetsFiles.get(version) ?? null);
    }
    return null;
  }

  source(): MetadataSource {
    const missing = (name: string) => new Error(`missing ${name}`);
    return {
      fetchRoot: async (version) => {
        this.#count(`${version}.root.json`);
        return this.roots.get(version) ?? null;
      },
      fetchTimestamp: async () => {
        this.#count('timestamp.json');
        return this.timestamp;
      },
      fetchSnapshot: async (version) => {
        this.#count(`${version}.snapshot.json`);
        const bytes = this.snapshots.get(version);
        if (!bytes) throw missing(`${version}.snapshot.json`);
        return bytes;
      },
      fetchTargets: async (version) => {
        this.#count(`${version}.targets.json`);
        const bytes = this.targetsFiles.get(version);
        if (!bytes) throw missing(`${version}.targets.json`);
        return bytes;
      },
    };
  }
}

/** Mutable clock for expiry tests. */
export class TestClock {
  time: number;
  constructor(start = Date.parse('2026-06-01T00:00:00Z')) {
    this.time = start;
  }
  now = () => new Date(this.time);
  advance(ms: number) {
    this.time += ms;
  }
}
