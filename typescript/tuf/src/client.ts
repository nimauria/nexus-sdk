import { createHash, timingSafeEqual } from 'node:crypto';
import { canonicalize } from './canonical.ts';
import {
  parseExpiry,
  topLevelRoles,
  verifyThreshold,
  type Envelope,
  type RoleKeys,
  type RootMetadata,
  type SnapshotMetadata,
  type TargetFile,
  type TargetsMetadata,
  type TimestampMetadata,
  type TopLevelRole,
} from './metadata.ts';

export type TufErrorCode =
  | 'malformed'
  | 'bad_signature'
  | 'version_mismatch'
  | 'rollback'
  | 'expired'
  | 'hash_mismatch'
  | 'length_mismatch'
  | 'too_large'
  | 'unavailable'
  | 'not_found';

export class TufError extends Error {
  readonly code: TufErrorCode;
  constructor(code: TufErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Fetches raw metadata bytes. `fetchRoot` returns null when that version does not exist. */
export interface MetadataSource {
  fetchRoot(version: number): Promise<Uint8Array | null>;
  fetchTimestamp(): Promise<Uint8Array>;
  fetchSnapshot(version: number): Promise<Uint8Array>;
  fetchTargets(version: number): Promise<Uint8Array>;
}

/** Local persistence for trusted metadata (rollback protection survives restarts). */
export interface TrustStore {
  load(role: TopLevelRole): Promise<Uint8Array | null>;
  save(role: TopLevelRole, bytes: Uint8Array): Promise<void>;
  remove(role: TopLevelRole): Promise<void>;
}

export class MemoryTrustStore implements TrustStore {
  readonly files = new Map<TopLevelRole, Uint8Array>();
  async load(role: TopLevelRole) {
    return this.files.get(role) ?? null;
  }
  async save(role: TopLevelRole, bytes: Uint8Array) {
    this.files.set(role, Uint8Array.from(bytes));
  }
  async remove(role: TopLevelRole) {
    this.files.delete(role);
  }
}

export const metadataLimits = {
  root: 512 * 1024,
  timestamp: 16 * 1024,
  snapshot: 4 * 1024 * 1024,
  targets: 64 * 1024 * 1024,
} as const satisfies Record<TopLevelRole, number>;

function parse<T>(bytes: Uint8Array, role: TopLevelRole): Envelope<T> {
  if (bytes.length > metadataLimits[role])
    throw new TufError('too_large', `${role} metadata is too large.`);
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(bytes).toString('utf8'));
  } catch {
    throw new TufError('malformed', `${role} metadata is not valid JSON.`);
  }
  const envelope = value as Envelope<{
    _type?: unknown;
    version?: unknown;
    expires?: unknown;
  }>;
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    !envelope.signed ||
    !Array.isArray(envelope.signatures) ||
    envelope.signed._type !== role ||
    !Number.isSafeInteger(envelope.signed.version) ||
    (envelope.signed.version as number) < 1 ||
    typeof envelope.signed.expires !== 'string'
  )
    throw new TufError('malformed', `${role} metadata is malformed.`);
  for (const s of envelope.signatures)
    if (!s || typeof s.keyid !== 'string' || typeof s.sig !== 'string')
      throw new TufError('malformed', `${role} signatures are malformed.`);
  const signed = envelope.signed as Record<string, unknown>;
  // TUF spec §5: clients must reject metadata from an incompatible major spec version.
  if (
    typeof signed.spec_version !== 'string' ||
    !/^1\.\d+(\.\d+)?$/.test(signed.spec_version)
  )
    throw new TufError(
      'malformed',
      `${role} metadata has an unsupported spec_version.`,
    );
  if (role === 'root' && !wellFormedRoot(signed))
    throw new TufError(
      'malformed',
      'Root metadata does not define keys and all top-level roles.',
    );
  try {
    // Signatures are over canonical JSON; content that cannot be canonicalized can never verify.
    canonicalize(envelope.signed);
  } catch {
    throw new TufError(
      'malformed',
      `${role} metadata cannot be canonicalized.`,
    );
  }
  return envelope as Envelope<T>;
}

function wellFormedRoot(signed: Record<string, unknown>): boolean {
  const keys = signed.keys;
  const roles = signed.roles as Record<string, unknown> | undefined;
  if (
    !keys ||
    typeof keys !== 'object' ||
    Array.isArray(keys) ||
    !roles ||
    typeof roles !== 'object'
  )
    return false;
  if (typeof signed.consistent_snapshot !== 'boolean') return false;
  return topLevelRoles.every((name) => {
    const role = Object.hasOwn(roles, name)
      ? (roles[name] as Partial<RoleKeys> | undefined)
      : undefined;
    return (
      !!role &&
      Array.isArray(role.keyids) &&
      role.keyids.every((id) => typeof id === 'string') &&
      Number.isSafeInteger(role.threshold) &&
      (role.threshold as number) >= 1
    );
  });
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function hexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

function sameKeys(
  a: RootMetadata,
  b: RootMetadata,
  role: TopLevelRole,
): boolean {
  const x = a.roles[role];
  const y = b.roles[role];
  return x.threshold === y.threshold && x.keyids.join() === y.keyids.join();
}

export interface TufClientOptions {
  source: MetadataSource;
  store: TrustStore;
  /** Root metadata shipped with the product: the initial trust anchor. */
  bootstrapRoot: Uint8Array;
  now?: () => Date;
  maxRootRotations?: number;
}

/**
 * Implements the TUF 1.0 client workflow (spec §5) for the top-level roles:
 * sequential root rotation with dual-threshold verification, timestamp and
 * snapshot rollback checks, version pinning between roles, expiry and
 * length/hash checks on referenced metadata.
 */
export class TufClient {
  readonly #source: MetadataSource;
  readonly #store: TrustStore;
  readonly #bootstrap: Uint8Array;
  readonly #now: () => Date;
  readonly #maxRotations: number;
  #root: Envelope<RootMetadata> | null = null;
  #timestamp: Envelope<TimestampMetadata> | null = null;
  #snapshot: Envelope<SnapshotMetadata> | null = null;
  #targets: Envelope<TargetsMetadata> | null = null;
  #targetsBytes: Uint8Array | null = null;

  constructor(options: TufClientOptions) {
    this.#source = options.source;
    this.#store = options.store;
    this.#bootstrap = options.bootstrapRoot;
    this.#now = options.now ?? (() => new Date());
    this.#maxRotations = options.maxRootRotations ?? 64;
  }

  get root(): RootMetadata {
    if (!this.#root)
      throw new TufError('unavailable', 'Metadata has not been loaded.');
    return this.#root.signed;
  }

  get targets(): TargetsMetadata | null {
    return this.#targets?.signed ?? null;
  }

  /** Loads the trusted root (stored or bootstrap) and any previously trusted metadata. */
  async load(): Promise<void> {
    const stored = await this.#store.load('root');
    const bootstrap = this.#selfSignedRoot(this.#bootstrap);
    let root = bootstrap;
    if (stored) {
      try {
        const candidate = this.#selfSignedRoot(stored);
        // Never let local state move trust backwards past the shipped anchor.
        if (candidate.signed.version >= bootstrap.signed.version)
          root = candidate;
      } catch {
        await this.#store.remove('root');
      }
    }
    this.#root = root;
    this.#timestamp = await this.#loadTrusted<TimestampMetadata>('timestamp');
    this.#snapshot = await this.#loadTrusted<SnapshotMetadata>('snapshot');
    this.#targets = await this.#loadTrusted<TargetsMetadata>('targets');
    this.#targetsBytes = this.#targets
      ? await this.#store.load('targets')
      : null;
  }

  #selfSignedRoot(bytes: Uint8Array): Envelope<RootMetadata> {
    const root = parse<RootMetadata>(bytes, 'root');
    if (!verifyThreshold(root, root.signed.keys, root.signed.roles.root))
      throw new TufError(
        'bad_signature',
        'Root metadata is not signed by its own root keys.',
      );
    return root;
  }

  async #loadTrusted<T>(
    role: Exclude<TopLevelRole, 'root'>,
  ): Promise<Envelope<T> | null> {
    const bytes = await this.#store.load(role);
    if (!bytes) return null;
    try {
      const envelope = parse<T>(bytes, role);
      if (verifyThreshold(envelope, this.root.keys, this.root.roles[role]))
        return envelope;
    } catch {
      /* fall through: discard unusable local state */
    }
    await this.#store.remove(role);
    return null;
  }

  #checkExpiry(role: TopLevelRole, expires: string) {
    if (this.#now() >= parseExpiry(expires))
      throw new TufError(
        'expired',
        `The ${role} metadata has expired. The repository may be stale or frozen.`,
      );
  }

  /** Runs the complete refresh workflow and returns the verified targets metadata. */
  async refresh(): Promise<TargetsMetadata> {
    if (!this.#root) await this.load();
    await this.#updateRoot();
    await this.#updateTimestamp();
    await this.#updateSnapshot();
    await this.#updateTargets();
    return this.#targets!.signed;
  }

  async #updateRoot() {
    let trusted = this.#root!;
    const original = trusted.signed;
    for (let i = 0; i < this.#maxRotations; i++) {
      const next = trusted.signed.version + 1;
      const bytes = await this.#source.fetchRoot(next);
      if (!bytes) break;
      const candidate = parse<RootMetadata>(bytes, 'root');
      if (
        !verifyThreshold(
          candidate,
          trusted.signed.keys,
          trusted.signed.roles.root,
        )
      )
        throw new TufError(
          'bad_signature',
          `Root v${next} is not signed by the previously trusted root keys.`,
        );
      if (
        !verifyThreshold(
          candidate,
          candidate.signed.keys,
          candidate.signed.roles.root,
        )
      )
        throw new TufError(
          'bad_signature',
          `Root v${next} is not signed by its own root keys.`,
        );
      if (candidate.signed.version !== next)
        throw new TufError(
          'version_mismatch',
          `Expected root v${next}, received v${candidate.signed.version}.`,
        );
      trusted = candidate;
      await this.#store.save('root', bytes);
    }
    this.#root = trusted;
    this.#checkExpiry('root', trusted.signed.expires);
    if (
      !sameKeys(original, trusted.signed, 'timestamp') ||
      !sameKeys(original, trusted.signed, 'snapshot')
    ) {
      // Key rotation recovers from a fast-forward attack: forget the old versions.
      this.#timestamp = null;
      this.#snapshot = null;
      await this.#store.remove('timestamp');
      await this.#store.remove('snapshot');
    }
  }

  async #updateTimestamp() {
    const bytes = await this.#source.fetchTimestamp();
    const candidate = parse<TimestampMetadata>(bytes, 'timestamp');
    if (!verifyThreshold(candidate, this.root.keys, this.root.roles.timestamp))
      throw new TufError(
        'bad_signature',
        'Timestamp metadata signature verification failed.',
      );
    const snapshotMeta = candidate.signed.meta?.['snapshot.json'];
    if (!snapshotMeta || !Number.isSafeInteger(snapshotMeta.version))
      throw new TufError(
        'malformed',
        'Timestamp metadata does not reference a snapshot.',
      );
    const previous = this.#timestamp?.signed;
    if (previous) {
      if (candidate.signed.version < previous.version)
        throw new TufError(
          'rollback',
          'Timestamp version decreased: possible rollback attack.',
        );
      if (snapshotMeta.version < previous.meta['snapshot.json'].version)
        throw new TufError(
          'rollback',
          'Snapshot version decreased: possible rollback attack.',
        );
    }
    this.#checkExpiry('timestamp', candidate.signed.expires);
    if (!previous || candidate.signed.version > previous.version) {
      this.#timestamp = candidate;
      await this.#store.save('timestamp', bytes);
    }
  }

  async #updateSnapshot() {
    const meta = this.#timestamp!.signed.meta['snapshot.json'];
    const bytes = await this.#source.fetchSnapshot(meta.version);
    this.#checkReferenced('snapshot', bytes, meta.length, meta.hashes);
    const candidate = parse<SnapshotMetadata>(bytes, 'snapshot');
    if (!verifyThreshold(candidate, this.root.keys, this.root.roles.snapshot))
      throw new TufError(
        'bad_signature',
        'Snapshot metadata signature verification failed.',
      );
    if (candidate.signed.version !== meta.version)
      throw new TufError(
        'version_mismatch',
        'Snapshot version does not match the timestamp.',
      );
    const previous = this.#snapshot?.signed;
    if (previous) {
      for (const [name, info] of Object.entries(previous.meta)) {
        const now = candidate.signed.meta[name];
        if (!now)
          throw new TufError('rollback', `Snapshot no longer lists ${name}.`);
        if (now.version < info.version)
          throw new TufError(
            'rollback',
            `${name} version decreased: possible rollback attack.`,
          );
      }
    }
    this.#checkExpiry('snapshot', candidate.signed.expires);
    this.#snapshot = candidate;
    await this.#store.save('snapshot', bytes);
  }

  async #updateTargets() {
    const meta = this.#snapshot!.signed.meta['targets.json'];
    if (!meta)
      throw new TufError(
        'malformed',
        'Snapshot does not reference targets metadata.',
      );
    if (this.#targets && this.#targets.signed.version === meta.version) {
      // Reuse only if the stored copy still verifies against the *current*
      // root (targets keys may have been rotated) and the snapshot reference.
      if (
        this.#stillTrusted(
          this.#targets,
          this.#targetsBytes,
          meta.length,
          meta.hashes,
        )
      ) {
        this.#checkExpiry('targets', this.#targets.signed.expires);
        return;
      }
      this.#targets = null;
      this.#targetsBytes = null;
      await this.#store.remove('targets');
    }
    const bytes = await this.#source.fetchTargets(meta.version);
    this.#checkReferenced('targets', bytes, meta.length, meta.hashes);
    const candidate = parse<TargetsMetadata>(bytes, 'targets');
    if (!verifyThreshold(candidate, this.root.keys, this.root.roles.targets))
      throw new TufError(
        'bad_signature',
        'Targets metadata signature verification failed.',
      );
    if (candidate.signed.version !== meta.version)
      throw new TufError(
        'version_mismatch',
        'Targets version does not match the snapshot.',
      );
    this.#checkExpiry('targets', candidate.signed.expires);
    if (
      typeof candidate.signed.targets !== 'object' ||
      candidate.signed.targets === null
    )
      throw new TufError('malformed', 'Targets metadata is malformed.');
    this.#targets = candidate;
    this.#targetsBytes = Uint8Array.from(bytes);
    await this.#store.save('targets', bytes);
  }

  #stillTrusted(
    envelope: Envelope<TargetsMetadata>,
    bytes: Uint8Array | null,
    length?: number,
    hashes?: Record<string, string>,
  ): boolean {
    if (!verifyThreshold(envelope, this.root.keys, this.root.roles.targets))
      return false;
    if (length === undefined && !hashes?.sha256) return true;
    if (!bytes) return false;
    try {
      this.#checkReferenced('targets', bytes, length, hashes);
      return true;
    } catch {
      return false;
    }
  }

  #checkReferenced(
    role: TopLevelRole,
    bytes: Uint8Array,
    length?: number,
    hashes?: Record<string, string>,
  ) {
    if (length !== undefined && bytes.length !== length)
      throw new TufError(
        'length_mismatch',
        `${role} metadata length does not match.`,
      );
    if (hashes?.sha256 && !hexEqual(sha256Hex(bytes), hashes.sha256))
      throw new TufError(
        'hash_mismatch',
        `${role} metadata hash does not match.`,
      );
  }

  /** Looks up a target in freshly verified metadata. */
  getTarget(path: string): TargetFile | null {
    if (!this.#targets)
      throw new TufError(
        'unavailable',
        'Targets metadata has not been refreshed.',
      );
    return Object.hasOwn(this.#targets.signed.targets, path)
      ? this.#targets.signed.targets[path]!
      : null;
  }

  /**
   * Offline access to the last verified targets. Signatures were verified when
   * stored; `expired` tells the caller whether the information is stale. Use
   * it to repair or verify already-installed files, never to accept new
   * releases.
   */
  offlineTargets(): { targets: TargetsMetadata; expired: boolean } | null {
    if (!this.#targets) return null;
    return {
      targets: this.#targets.signed,
      expired: this.#now() >= parseExpiry(this.#targets.signed.expires),
    };
  }
}

/** Verifies downloaded bytes (or a precomputed digest) against a signed target. */
export function verifyTarget(
  target: TargetFile,
  actual: { length: number; sha256: string },
): void {
  if (actual.length !== target.length)
    throw new TufError(
      'length_mismatch',
      `Expected ${target.length} bytes, received ${actual.length}.`,
    );
  if (!hexEqual(actual.sha256.toLowerCase(), target.hashes.sha256))
    throw new TufError(
      'hash_mismatch',
      'The downloaded file does not match its signed hash.',
    );
}
