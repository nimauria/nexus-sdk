import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as nodeSign,
  verify as nodeVerify,
  type KeyObject,
} from 'node:crypto';
import { canonicalize } from './canonical.ts';

/** TUF public key representation (ed25519, hex-encoded raw public key). */
export interface TufKey {
  keytype: 'ed25519';
  scheme: 'ed25519';
  keyval: { public: string };
}

/** DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32-byte key follows. */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function tufKeyFromRaw(publicKey: Uint8Array): TufKey {
  if (publicKey.length !== 32)
    throw new Error('Ed25519 public keys are 32 bytes.');
  return {
    keytype: 'ed25519',
    scheme: 'ed25519',
    keyval: { public: Buffer.from(publicKey).toString('hex') },
  };
}

export function rawPublicKey(key: KeyObject): Buffer {
  const der = key.export({ format: 'der', type: 'spki' });
  if (!der.subarray(0, 12).equals(ED25519_SPKI_PREFIX))
    throw new Error('Not an Ed25519 public key.');
  return der.subarray(12);
}

export function publicKeyObject(key: TufKey): KeyObject {
  if (key.keytype !== 'ed25519' || key.scheme !== 'ed25519')
    throw new Error(`Unsupported key type ${key.keytype}/${key.scheme}.`);
  if (!/^[0-9a-f]{64}$/.test(key.keyval.public))
    throw new Error('Malformed ed25519 public key.');
  return createPublicKey({
    key: Buffer.concat([
      ED25519_SPKI_PREFIX,
      Buffer.from(key.keyval.public, 'hex'),
    ]),
    format: 'der',
    type: 'spki',
  });
}

/** keyid = SHA-256 of the canonical JSON key object (TUF convention). */
export function keyId(key: TufKey): string {
  return createHash('sha256').update(canonicalize(key)).digest('hex');
}

/**
 * A signer produces signatures for one key. The private key may live in
 * memory, an encrypted database column, an HSM or an offline machine; callers
 * only see this interface.
 */
export interface Signer {
  readonly keyid: string;
  readonly publicKey: TufKey;
  sign(message: Uint8Array): Promise<Uint8Array>;
}

export class InMemorySigner implements Signer {
  readonly keyid: string;
  readonly publicKey: TufKey;
  readonly #privateKey: KeyObject;

  constructor(privateKey: KeyObject) {
    if (privateKey.asymmetricKeyType !== 'ed25519')
      throw new Error('Only Ed25519 keys are supported.');
    this.#privateKey = privateKey;
    this.publicKey = tufKeyFromRaw(rawPublicKey(createPublicKey(privateKey)));
    this.keyid = keyId(this.publicKey);
  }

  static generate(): InMemorySigner {
    return new InMemorySigner(generateKeyPairSync('ed25519').privateKey);
  }

  /** Loads a PKCS#8 DER private key. */
  static fromPkcs8(der: Uint8Array): InMemorySigner {
    return new InMemorySigner(
      createPrivateKey({ key: Buffer.from(der), format: 'der', type: 'pkcs8' }),
    );
  }

  exportPkcs8(): Buffer {
    return this.#privateKey.export({ format: 'der', type: 'pkcs8' });
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    return nodeSign(null, message, this.#privateKey);
  }

  // Never allow accidental serialisation of the private key into logs or JSON.
  toJSON() {
    return { keyid: this.keyid, publicKey: this.publicKey };
  }
}

export function verifySignature(
  key: TufKey,
  message: Uint8Array,
  signatureHex: string,
): boolean {
  if (!/^[0-9a-f]{128}$/.test(signatureHex)) return false;
  try {
    return nodeVerify(
      null,
      message,
      publicKeyObject(key),
      Buffer.from(signatureHex, 'hex'),
    );
  } catch {
    return false;
  }
}
