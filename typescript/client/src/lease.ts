import { createHash } from 'node:crypto';
import {
  keyId,
  tufKeyFromRaw,
  verifyDocument,
  type Envelope,
  type TufKey,
} from '@nimauria/nexus-tuf';

export const LEASE_TYPE = 'nexus-licence-lease';
export const LICENSING_KEYS_TARGET = 'nexus/licensing-keys.json';

export interface LeaseDocument {
  _type: typeof LEASE_TYPE;
  spec: 1;
  leaseId: string;
  licenceId: string;
  product: string;
  installationId: string;
  deviceKeyId: string | null;
  licenceType: string;
  status: string;
  features: string[];
  channels: string[] | null;
  issuedAt: string;
  refreshAfter: string;
  validUntil: string;
  licenceExpiresAt: string | null;
  updateEligibleUntil: string | null;
  supportUntil: string | null;
}

/**
 * - `valid`: use the licence.
 * - `refresh_due`: still valid; refresh the lease when online.
 * - `expired`: the offline window (or the licence) has ended; apply the
 *   product's enforcement policy (`continue`, `restrict_features`, `block`).
 * - `invalid`: not a genuine lease for this product/installation/device, or
 *   the licence is suspended/revoked.
 */
export type LeaseState = 'valid' | 'refresh_due' | 'expired' | 'invalid';

export interface LeaseVerification {
  state: LeaseState;
  /** Machine-readable reason for anything other than `valid`. */
  reason: string | null;
  lease: LeaseDocument | null;
}

export interface LeaseExpectation {
  keys: readonly TufKey[];
  product: string;
  installationId: string;
  /** Accepted ids of this installation's device key, or null when no device key is held. */
  deviceKeyIds: readonly string[] | null;
  now: Date;
  /** Tolerated clock skew for `issuedAt` in the future (default 5 minutes). */
  clockSkewMs?: number;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;

function time(value: unknown): number | null {
  if (typeof value !== 'string' || !ISO.test(value)) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

function invalid(
  reason: string,
  lease: LeaseDocument | null = null,
): LeaseVerification {
  return { state: 'invalid', reason, lease };
}

/**
 * Ids under which a device key may appear in `lease.deviceKeyId`: the TUF
 * keyid of the Ed25519 key (SHA-256 of its canonical TufKey form) and the
 * SHA-256 of the raw 32-byte public key. Both are collision-resistant
 * commitments to the same key.
 */
export function deviceKeyIds(rawPublicKey: Uint8Array): string[] {
  return [
    keyId(tufKeyFromRaw(rawPublicKey)),
    createHash('sha256').update(rawPublicKey).digest('hex'),
  ];
}

/** Pure, offline lease evaluation. Never throws. */
export function evaluateLease(
  envelope: unknown,
  expected: LeaseExpectation,
): LeaseVerification {
  if (!envelope || typeof envelope !== 'object') return invalid('malformed');
  const env = envelope as Envelope<Record<string, unknown>>;
  const signed = env.signed;
  if (!signed || typeof signed !== 'object' || !Array.isArray(env.signatures))
    return invalid('malformed');
  if (signed._type !== LEASE_TYPE) return invalid('wrong_type');
  if (expected.keys.length === 0) return invalid('no_trusted_keys');
  let signatureOk: boolean;
  try {
    signatureOk = verifyDocument(env, expected.keys, LEASE_TYPE);
  } catch {
    signatureOk = false;
  }
  if (!signatureOk) return invalid('bad_signature');
  if (signed.spec !== 1) return invalid('unsupported_spec');
  const issuedAt = time(signed.issuedAt);
  const refreshAfter = time(signed.refreshAfter);
  const validUntil = time(signed.validUntil);
  if (
    issuedAt === null ||
    refreshAfter === null ||
    validUntil === null ||
    typeof signed.leaseId !== 'string' ||
    typeof signed.product !== 'string' ||
    typeof signed.installationId !== 'string' ||
    typeof signed.status !== 'string' ||
    (signed.deviceKeyId !== null && typeof signed.deviceKeyId !== 'string')
  )
    return invalid('malformed');
  const lease = signed as unknown as LeaseDocument;
  if (lease.product !== expected.product)
    return invalid('wrong_product', lease);
  if (lease.installationId !== expected.installationId)
    return invalid('wrong_installation', lease);
  if (lease.deviceKeyId !== null) {
    const id = lease.deviceKeyId.toLowerCase();
    if (!expected.deviceKeyIds || !expected.deviceKeyIds.includes(id))
      return invalid('wrong_device', lease);
  }
  if (lease.status === 'suspended' || lease.status === 'revoked')
    return invalid(`licence_${lease.status}`, lease);
  const now = expected.now.getTime();
  if (issuedAt > now + (expected.clockSkewMs ?? 5 * 60_000))
    return invalid('not_yet_valid', lease);
  if (lease.status === 'expired')
    return { state: 'expired', reason: 'licence_expired', lease };
  if (lease.status !== 'active') return invalid('unknown_status', lease);
  if (now >= validUntil)
    return { state: 'expired', reason: 'lease_expired', lease };
  if (now >= refreshAfter)
    return { state: 'refresh_due', reason: 'refresh_due', lease };
  return { state: 'valid', reason: null, lease };
}

/** Parses `nexus/licensing-keys.json` (`{ "keys": [TufKey, ...] }`). */
export function parseLicensingKeys(bytes: Uint8Array): TufKey[] {
  const value = JSON.parse(Buffer.from(bytes).toString('utf8')) as {
    keys?: unknown;
  };
  if (!value || !Array.isArray(value.keys))
    throw new Error('Licensing keys document is malformed.');
  return value.keys.map((key) => {
    const k = key as TufKey;
    if (
      !k ||
      k.keytype !== 'ed25519' ||
      k.scheme !== 'ed25519' ||
      typeof k.keyval?.public !== 'string' ||
      !/^[0-9a-f]{64}$/.test(k.keyval.public)
    )
      throw new Error('Licensing keys document contains an unsupported key.');
    return {
      keytype: 'ed25519',
      scheme: 'ed25519',
      keyval: { public: k.keyval.public },
    };
  });
}
