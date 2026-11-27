import { canonicalBytes } from './canonical.ts';
import { keyId, verifySignature, type Signer, type TufKey } from './keys.ts';
import type { Envelope } from './metadata.ts';

/**
 * Signed documents outside the TUF role hierarchy (licence leases, release
 * manifests). They reuse the TUF envelope and canonical JSON so that one
 * verifier implementation serves every client.
 */
export interface SignedDocument {
  _type: string;
  [key: string]: unknown;
}

export async function signDocument<T extends SignedDocument>(
  document: T,
  signer: Signer,
): Promise<Envelope<T>> {
  const sig = await signer.sign(canonicalBytes(document));
  return {
    signed: document,
    signatures: [
      { keyid: signer.keyid, sig: Buffer.from(sig).toString('hex') },
    ],
  };
}

/** True when at least one signature is valid for one of the trusted keys. */
export function verifyDocument(
  envelope: Envelope<unknown>,
  trusted: readonly TufKey[],
  expectedType: string,
): boolean {
  const signed = envelope?.signed as SignedDocument | undefined;
  if (
    !signed ||
    signed._type !== expectedType ||
    !Array.isArray(envelope.signatures)
  )
    return false;
  const bytes = canonicalBytes(signed);
  const byId = new Map(trusted.map((k) => [keyId(k), k]));
  return envelope.signatures.some((s) => {
    const key = byId.get(s.keyid);
    return key ? verifySignature(key, bytes, s.sig) : false;
  });
}
