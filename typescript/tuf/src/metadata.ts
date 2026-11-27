import { canonicalBytes, canonicalJsonText } from './canonical.ts';
import { keyId, verifySignature, type Signer, type TufKey } from './keys.ts';

export const SPEC_VERSION = '1.0.31';
export const topLevelRoles = [
  'root',
  'targets',
  'snapshot',
  'timestamp',
] as const;
export type TopLevelRole = (typeof topLevelRoles)[number];

export interface Signature {
  keyid: string;
  sig: string;
}

export interface Envelope<T> {
  signed: T;
  signatures: Signature[];
}

export interface RoleKeys {
  keyids: string[];
  threshold: number;
}

export interface RootMetadata {
  _type: 'root';
  spec_version: string;
  version: number;
  expires: string;
  consistent_snapshot: boolean;
  keys: Record<string, TufKey>;
  roles: Record<TopLevelRole, RoleKeys>;
}

export interface MetaFile {
  version: number;
  length?: number;
  hashes?: Record<string, string>;
}

export interface TimestampMetadata {
  _type: 'timestamp';
  spec_version: string;
  version: number;
  expires: string;
  meta: { 'snapshot.json': MetaFile };
}

export interface SnapshotMetadata {
  _type: 'snapshot';
  spec_version: string;
  version: number;
  expires: string;
  meta: Record<string, MetaFile>;
}

export interface TargetFile {
  length: number;
  hashes: { sha256: string } & Record<string, string>;
  custom?: Record<string, unknown>;
}

export interface TargetsMetadata {
  _type: 'targets';
  spec_version: string;
  version: number;
  expires: string;
  targets: Record<string, TargetFile>;
}

export type AnyMetadata =
  RootMetadata | TimestampMetadata | SnapshotMetadata | TargetsMetadata;

/** TUF timestamps carry second precision with a literal Z. */
export function formatExpiry(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function parseExpiry(value: string): Date {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value))
    throw new Error(`Malformed expiry "${value}".`);
  return new Date(value);
}

export async function signEnvelope<T>(
  signed: T,
  signers: readonly Signer[],
): Promise<Envelope<T>> {
  const bytes = canonicalBytes(signed);
  const signatures: Signature[] = [];
  const seen = new Set<string>();
  for (const signer of signers) {
    if (seen.has(signer.keyid)) continue;
    seen.add(signer.keyid);
    signatures.push({
      keyid: signer.keyid,
      sig: Buffer.from(await signer.sign(bytes)).toString('hex'),
    });
  }
  return { signed, signatures };
}

/** Adds signatures to an existing envelope, e.g. during an offline root ceremony. */
export async function addSignatures<T>(
  envelope: Envelope<T>,
  signers: readonly Signer[],
): Promise<Envelope<T>> {
  const extra = await signEnvelope(envelope.signed, signers);
  const existing = new Set(envelope.signatures.map((s) => s.keyid));
  return {
    signed: envelope.signed,
    signatures: [
      ...envelope.signatures,
      ...extra.signatures.filter((s) => !existing.has(s.keyid)),
    ],
  };
}

/**
 * Counts valid signatures by distinct authorised keys and checks the
 * threshold. Unknown keyids and duplicate signatures are ignored, never
 * counted twice.
 */
export function verifyThreshold(
  envelope: Envelope<unknown>,
  keys: Record<string, TufKey>,
  role: RoleKeys,
): boolean {
  if (
    !role ||
    !Array.isArray(role.keyids) ||
    !Number.isInteger(role.threshold) ||
    role.threshold < 1
  )
    return false;
  if (
    !keys ||
    typeof keys !== 'object' ||
    !envelope ||
    !Array.isArray(envelope.signatures)
  )
    return false;
  const bytes = canonicalBytes(envelope.signed);
  const valid = new Set<string>();
  for (const signature of envelope.signatures) {
    if (
      !signature ||
      typeof signature.keyid !== 'string' ||
      typeof signature.sig !== 'string'
    )
      continue;
    if (valid.has(signature.keyid) || !role.keyids.includes(signature.keyid))
      continue;
    const key = Object.hasOwn(keys, signature.keyid)
      ? keys[signature.keyid]
      : undefined;
    // A key whose id does not match its content is never trusted.
    try {
      if (!key || keyId(key) !== signature.keyid) continue;
    } catch {
      continue; // key material that cannot be canonicalized is never trusted
    }
    if (verifySignature(key, bytes, signature.sig)) valid.add(signature.keyid);
  }
  return valid.size >= role.threshold;
}

export interface RoleAssignment {
  keys: TufKey[];
  threshold: number;
}

export function buildRoot(input: {
  version: number;
  expires: Date;
  roles: Record<TopLevelRole, RoleAssignment>;
}): RootMetadata {
  const keys: Record<string, TufKey> = {};
  const roles = {} as Record<TopLevelRole, RoleKeys>;
  for (const role of topLevelRoles) {
    const assignment = input.roles[role];
    if (
      assignment.threshold < 1 ||
      assignment.threshold > assignment.keys.length
    )
      throw new Error(
        `The ${role} threshold must be between 1 and its number of keys.`,
      );
    const ids = assignment.keys.map((k) => {
      const id = keyId(k);
      keys[id] = k;
      return id;
    });
    roles[role] = {
      keyids: [...new Set(ids)].sort(),
      threshold: assignment.threshold,
    };
  }
  return {
    _type: 'root',
    spec_version: SPEC_VERSION,
    version: input.version,
    expires: formatExpiry(input.expires),
    consistent_snapshot: true,
    keys,
    roles,
  };
}

export function buildTargets(
  version: number,
  expires: Date,
  targets: Record<string, TargetFile>,
): TargetsMetadata {
  return {
    _type: 'targets',
    spec_version: SPEC_VERSION,
    version,
    expires: formatExpiry(expires),
    targets,
  };
}

export function buildSnapshot(
  version: number,
  expires: Date,
  targetsVersion: number,
): SnapshotMetadata {
  return {
    _type: 'snapshot',
    spec_version: SPEC_VERSION,
    version,
    expires: formatExpiry(expires),
    meta: { 'targets.json': { version: targetsVersion } },
  };
}

export function buildTimestamp(
  version: number,
  expires: Date,
  snapshot: { version: number; bytes: Uint8Array },
  sha256: (bytes: Uint8Array) => string,
): TimestampMetadata {
  return {
    _type: 'timestamp',
    spec_version: SPEC_VERSION,
    version,
    expires: formatExpiry(expires),
    meta: {
      'snapshot.json': {
        version: snapshot.version,
        length: snapshot.bytes.length,
        hashes: { sha256: sha256(snapshot.bytes) },
      },
    },
  };
}

/**
 * Serialises metadata for publication (stable bytes; hashes are computed over
 * these). Canonical JSON with control characters escaped so the file is valid
 * JSON for every TUF client; see `canonicalJsonText`.
 */
export function serializeEnvelope(envelope: Envelope<unknown>): Buffer {
  return Buffer.from(canonicalJsonText(envelope), 'utf8');
}
