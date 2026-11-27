import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import {
  keyId,
  publicKeyObject,
  rawPublicKey,
  tufKeyFromRaw,
  type TufKey,
} from '@nimauria/nexus-tuf';

/**
 * Client side of the lockdown for licensed products (wire formats in
 * docs/PROTOCOL.md, "Lockdown extensions"). Free products
 * (`licensingMode: none`) never use any of this.
 */

export const ENDPOINTS_TARGET = 'nexus/endpoints.json';
export const API_KEYS_TARGET = 'nexus/api-keys.json';
export const REVOCATIONS_TARGET = 'nexus/revocations.json';

export const REQUEST_SIGNATURE_HEADER = 'Nexus-Signature';
export const REQUEST_NONCE_HEADER = 'Nexus-Request-Nonce';
export const RESPONSE_SIGNATURE_HEADER = 'Nexus-Response-Signature';

/** A8: local clock this far behind the time high-water mark makes cached trust stale. */
export const CLOCK_ROLLBACK_TOLERANCE_MS = 24 * 3600_000;

const sha256Hex = (data: Uint8Array | string) =>
  createHash('sha256').update(data).digest('hex');

/** 16 random bytes, base64url (22 characters). */
export function newNonce(): string {
  return randomBytes(16).toString('base64url');
}

/** `nexus-req:v1\nMETHOD\npath?query\nts\nnonce\nsha256hex(body)` */
export function requestSigningMessage(
  method: string,
  target: string,
  ts: number,
  nonce: string,
  body: Uint8Array,
): string {
  return `nexus-req:v1\n${method.toUpperCase()}\n${target}\n${ts}\n${nonce}\n${sha256Hex(body)}`;
}

/** `nexus-resp:v1\nstatus\nnonce\nts\nsha256hex(body)` */
export function responseSigningMessage(
  status: number,
  nonce: string,
  ts: number,
  body: Uint8Array,
): string {
  return `nexus-resp:v1\n${status}\n${nonce}\n${ts}\n${sha256Hex(body)}`;
}

/** `nexus-register:v1\nproduct\nchallenge\npublicKey(base64url)` */
export function registrationProofMessage(
  product: string,
  challenge: string,
  publicKey: string,
): string {
  return `nexus-register:v1\n${product}\n${challenge}\n${publicKey}`;
}

/** Parses `k=v,k=v` header parameters; null when malformed or duplicated. */
export function parseSignatureParams(
  header: string | null | undefined,
): Record<string, string> | null {
  if (!header || header.length > 1024) return null;
  const out: Record<string, string> = {};
  for (const part of header.split(',')) {
    const index = part.indexOf('=');
    if (index <= 0) return null;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!/^[a-z]{1,16}$/.test(key) || Object.hasOwn(out, key)) return null;
    out[key] = value;
  }
  return out;
}

/**
 * The installation key (A6): an Ed25519 key pair generated in software at
 * registration. It is never derived from hardware identifiers.
 */
export class InstallationKey {
  readonly privateKey: KeyObject;
  /** Raw 32-byte public key, base64url (as sent at registration). */
  readonly publicKey: string;
  /** TUF key id of the public key (`keyid` in Nexus-Signature). */
  readonly keyId: string;

  constructor(privateKey: KeyObject) {
    if (
      privateKey.asymmetricKeyType !== 'ed25519' ||
      privateKey.type !== 'private'
    )
      throw new TypeError(
        'The installation key must be an Ed25519 private key.',
      );
    this.privateKey = privateKey;
    const raw = rawPublicKey(createPublicKey(privateKey));
    this.publicKey = raw.toString('base64url');
    this.keyId = keyId(tufKeyFromRaw(raw));
  }

  static generate(): InstallationKey {
    return new InstallationKey(generateKeyPairSync('ed25519').privateKey);
  }

  static fromPkcs8(bytes: Uint8Array): InstallationKey {
    return new InstallationKey(
      createPrivateKey({
        key: Buffer.from(bytes),
        format: 'der',
        type: 'pkcs8',
      }),
    );
  }

  pkcs8(): Buffer {
    return this.privateKey.export({ format: 'der', type: 'pkcs8' });
  }

  signText(message: string): string {
    return sign(null, Buffer.from(message, 'utf8'), this.privateKey).toString(
      'base64url',
    );
  }

  /** Registration proof over `registrationProofMessage(product, challenge, publicKey)`. */
  proof(product: string, challenge: string): string {
    return this.signText(
      registrationProofMessage(product, challenge, this.publicKey),
    );
  }

  /** `Nexus-Signature` header value for a request. */
  signatureHeader(
    method: string,
    url: URL,
    body: Uint8Array,
    ts: number,
    nonce: string,
  ): string {
    const target = `${url.pathname}${url.search}`;
    const sig = this.signText(
      requestSigningMessage(method, target, ts, nonce, body),
    );
    return `keyid=${this.keyId},ts=${ts},nonce=${nonce},sig=${sig}`;
  }
}

export type ResponseSignatureCheck =
  | { ok: true; keyid: string; ts: number }
  | {
      ok: false;
      reason: 'missing' | 'malformed' | 'unknown_key' | 'bad_signature';
    };

/** Verifies `Nexus-Response-Signature` against trusted API keys. */
export function checkResponseSignature(
  header: string | null,
  status: number,
  nonce: string,
  body: Uint8Array,
  keys: readonly TufKey[],
): ResponseSignatureCheck {
  if (!header) return { ok: false, reason: 'missing' };
  const params = parseSignatureParams(header);
  const { keyid, ts, sig } = params ?? {};
  if (
    !keyid ||
    !ts ||
    !sig ||
    !/^[0-9a-f]{64}$/.test(keyid) ||
    !/^\d{1,12}$/.test(ts) ||
    !/^[A-Za-z0-9_-]{86}$/.test(sig)
  )
    return { ok: false, reason: 'malformed' };
  const key = keys.find((k) => keyId(k) === keyid);
  if (!key) return { ok: false, reason: 'unknown_key' };
  let valid: boolean;
  try {
    valid = verify(
      null,
      Buffer.from(
        responseSigningMessage(status, nonce, Number(ts), body),
        'utf8',
      ),
      publicKeyObject(key),
      Buffer.from(sig, 'base64url'),
    );
  } catch {
    valid = false;
  }
  return valid
    ? { ok: true, keyid, ts: Number(ts) }
    : { ok: false, reason: 'bad_signature' };
}

// ------------------------------------------------------------ signed documents

export interface EndpointsDocument {
  _type: 'nexus-endpoints';
  version: number;
  product: string;
  api: string[];
  downloads: string[];
  pins: { host: string; spkiSha256: string[] }[];
}

export interface ApiKeysDocument {
  _type: 'nexus-api-keys';
  version: number;
  product: string;
  keys: TufKey[];
}

export interface RevocationsDocument {
  _type: 'nexus-revocations';
  version: number;
  product: string;
  licences: string[];
  installations: string[];
  installationKeys: string[];
}

function parseJsonObject(
  bytes: Uint8Array,
  type: string,
): Record<string, unknown> {
  const value = JSON.parse(Buffer.from(bytes).toString('utf8')) as unknown;
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error(`${type} is not a JSON object.`);
  const o = value as Record<string, unknown>;
  if (o._type !== type) throw new Error(`Expected a ${type} document.`);
  if (!Number.isInteger(o.version) || (o.version as number) < 1)
    throw new Error(`${type} has an invalid version.`);
  return o;
}

const stringList = (value: unknown, what: string, pattern?: RegExp) => {
  if (
    !Array.isArray(value) ||
    value.some((v) => typeof v !== 'string' || (pattern && !pattern.test(v)))
  )
    throw new Error(`${what} must be a list of strings.`);
  return value as string[];
};

export function parseEndpoints(
  bytes: Uint8Array,
  product: string,
): EndpointsDocument {
  const o = parseJsonObject(bytes, 'nexus-endpoints');
  if (o.product !== product)
    throw new Error('The endpoints document is for another product.');
  const urls = (value: unknown, what: string) =>
    stringList(value, what).map((u) => {
      const url = new URL(u);
      if (url.protocol !== 'https:' && url.protocol !== 'http:')
        throw new Error(`${what} must be http(s).`);
      return u;
    });
  if (!Array.isArray(o.pins)) throw new Error('pins must be a list.');
  return {
    _type: 'nexus-endpoints',
    version: o.version as number,
    product,
    api: urls(o.api, 'api'),
    downloads: urls(o.downloads, 'downloads'),
    pins: o.pins.map((p) => {
      const pin = p as { host?: unknown; spkiSha256?: unknown };
      if (typeof pin.host !== 'string')
        throw new Error('pin.host must be a string.');
      return {
        host: pin.host,
        spkiSha256: stringList(pin.spkiSha256, 'spkiSha256', /^[a-f0-9]{64}$/),
      };
    }),
  };
}

export function parseApiKeys(
  bytes: Uint8Array,
  product: string,
): ApiKeysDocument {
  const o = parseJsonObject(bytes, 'nexus-api-keys');
  if (o.product !== product)
    throw new Error('The API keys document is for another product.');
  if (!Array.isArray(o.keys)) throw new Error('keys must be a list.');
  const keys = o.keys.map((key) => {
    const k = key as TufKey;
    if (
      !k ||
      k.keytype !== 'ed25519' ||
      k.scheme !== 'ed25519' ||
      typeof k.keyval?.public !== 'string' ||
      !/^[0-9a-f]{64}$/.test(k.keyval.public)
    )
      throw new Error('The API keys document contains an unsupported key.');
    return {
      keytype: 'ed25519',
      scheme: 'ed25519',
      keyval: { public: k.keyval.public },
    } satisfies TufKey;
  });
  return {
    _type: 'nexus-api-keys',
    version: o.version as number,
    product,
    keys,
  };
}

export function parseRevocations(
  bytes: Uint8Array,
  product: string,
): RevocationsDocument {
  const o = parseJsonObject(bytes, 'nexus-revocations');
  if (o.product !== product)
    throw new Error('The revocations document is for another product.');
  return {
    _type: 'nexus-revocations',
    version: o.version as number,
    product,
    licences: stringList(o.licences, 'licences'),
    installations: stringList(o.installations, 'installations'),
    installationKeys: stringList(o.installationKeys, 'installationKeys'),
  };
}

/** Normalised form used to compare a configured URL with an allowlisted one. */
export function endpointKey(url: string | URL): string {
  const u = new URL(url);
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`.toLowerCase();
}

// ------------------------------------------------------------ integrity (A7)

/**
 * Tree digest of an installed package: sha256 over the sorted lines
 * `"<path>\0<sha256hex>\n"` for every regular file (archive member paths,
 * `./` prefixes removed, `\` normalised to `/`). Nexus signs the expected
 * digest as `custom.nexus.treeDigest` of the package target.
 */
export function treeDigest(
  files: Iterable<{ path: string; sha256: string }>,
): string {
  const lines = [...files]
    .map((f) => ({
      path: f.path.replace(/\\/g, '/').replace(/^(\.\/)+/, ''),
      sha256: f.sha256.toLowerCase(),
    }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((f) => `${f.path}\0${f.sha256}\n`);
  return sha256Hex(lines.join(''));
}
