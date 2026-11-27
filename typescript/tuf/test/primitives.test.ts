import { createHash, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CanonicalJsonError,
  InMemorySigner,
  addSignatures,
  buildRoot,
  canonicalBytes,
  canonicalize,
  canonicalJsonText,
  formatExpiry,
  keyId,
  parseExpiry,
  publicKeyObject,
  rawPublicKey,
  serializeEnvelope,
  signDocument,
  signEnvelope,
  tufKeyFromRaw,
  verifyDocument,
  verifySignature,
  verifyThreshold,
  type Envelope,
  type TufKey,
} from '../src/index.ts';

describe('canonical JSON', () => {
  it('sorts object keys by code point at every depth and keeps array order', () => {
    expect(canonicalize({ b: 1, a: 2, A: 3, _: 4, '0': 5 })).toBe(
      '{"0":5,"A":3,"_":4,"a":2,"b":1}',
    );
    expect(canonicalize({ z: [3, 1, 2], a: { y: true, x: null } })).toBe(
      '{"a":{"x":null,"y":true},"z":[3,1,2]}',
    );
  });

  it('emits no insignificant whitespace and handles scalars', () => {
    expect(canonicalize(null)).toBe('null');
    expect(canonicalize(true)).toBe('true');
    expect(canonicalize(false)).toBe('false');
    expect(canonicalize(-42)).toBe('-42');
    expect(canonicalize(0)).toBe('0');
    expect(canonicalize(-0)).toBe('0');
    expect(canonicalize(Number.MAX_SAFE_INTEGER)).toBe('9007199254740991');
    expect(canonicalize([])).toBe('[]');
    expect(canonicalize({})).toBe('{}');
  });

  it('escapes only quote and backslash; control characters are emitted raw', () => {
    expect(canonicalize('a"b\\c')).toBe('"a\\"b\\\\c"');
    expect(canonicalize('line\nbreak\ttab')).toBe('"line\nbreak\ttab"');
    expect(canonicalize('\u0001')).toBe('"\u0001"');
    expect(canonicalize('/')).toBe('"/"');
  });

  it('emits Unicode values as raw UTF-8', () => {
    expect(canonicalize({ name: 'Ünïcødé ✓ 😀' })).toBe(
      '{"name":"Ünïcødé ✓ 😀"}',
    );
    expect(
      canonicalBytes('é').equals(Buffer.from([0x22, 0xc3, 0xa9, 0x22])),
    ).toBe(true);
    expect(
      canonicalBytes('😀').equals(Buffer.from('"\u{1F600}"', 'utf8')),
    ).toBe(true);
  });

  it('rejects floats, non-finite and unsafe numbers', () => {
    for (const value of [
      1.5,
      -0.1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      2 ** 53,
      -(2 ** 53),
    ])
      expect(() => canonicalize({ value })).toThrow(CanonicalJsonError);
  });

  it('rejects undefined, functions, symbols and bigints', () => {
    expect(() => canonicalize({ a: undefined })).toThrow(CanonicalJsonError);
    expect(() => canonicalize([undefined])).toThrow(CanonicalJsonError);
    expect(() => canonicalize(undefined)).toThrow(CanonicalJsonError);
    expect(() => canonicalize(() => 1)).toThrow(CanonicalJsonError);
    expect(() => canonicalize(Symbol('x'))).toThrow(CanonicalJsonError);
    expect(() => canonicalize(1n)).toThrow(CanonicalJsonError);
  });

  it('rejects non-ASCII and control-character object keys', () => {
    expect(() => canonicalize({ é: 1 })).toThrow(CanonicalJsonError);
    expect(() => canonicalize({ nested: { ключ: 1 } })).toThrow(
      CanonicalJsonError,
    );
    expect(() => canonicalize({ 'a\nb': 1 })).toThrow(CanonicalJsonError);
    expect(() => canonicalize({ '\u007f': 1 })).toThrow(CanonicalJsonError);
    expect(canonicalize({ ' ~': 1 })).toBe('{" ~":1}');
  });

  it('publishes files as valid JSON: control characters escaped, otherwise canonical', async () => {
    const value = {
      notes: 'line 1\nline 2\t\u0000"q"\\',
      b: 'é',
      a: [1, null],
    };
    const text = canonicalJsonText(value);
    expect(text).toBe(
      '{"a":[1,null],"b":"é","notes":"line 1\\u000aline 2\\u0009\\u0000\\"q\\"\\\\"}',
    );
    expect(JSON.parse(text)).toEqual(value);
    expect(canonicalize(JSON.parse(text))).toBe(canonicalize(value));
    const plain = { b: 1, a: 'x ✓' };
    expect(canonicalJsonText(plain)).toBe(canonicalize(plain));
    // Signatures over the canonical form verify after a round trip through the published file.
    const signer = InMemorySigner.generate();
    const envelope = await signEnvelope(
      { _type: 'targets', notes: 'multi\nline' },
      [signer],
    );
    const reparsed = JSON.parse(serializeEnvelope(envelope).toString('utf8'));
    expect(
      verifyThreshold(
        reparsed,
        { [signer.keyid]: signer.publicKey },
        { keyids: [signer.keyid], threshold: 1 },
      ),
    ).toBe(true);
  });

  it('is stable regardless of insertion order', () => {
    const a = { keys: { b: 1, a: 2 }, list: [{ y: 1, x: 2 }] };
    const b = { list: [{ x: 2, y: 1 }], keys: { a: 2, b: 1 } };
    expect(canonicalize(a)).toBe(canonicalize(b));
  });
});

// RFC 8032 section 7.1, test 1.
const RFC_SEED =
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const RFC_PUBLIC =
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const RFC_SIGNATURE =
  'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';

function rfcSigner(): InMemorySigner {
  return InMemorySigner.fromPkcs8(
    Buffer.from('302e020100300506032b657004220420' + RFC_SEED, 'hex'),
  );
}

describe('keys', () => {
  it('derives the keyid as SHA-256 of the canonical key object', () => {
    const key = tufKeyFromRaw(Buffer.from(RFC_PUBLIC, 'hex'));
    const expected = createHash('sha256')
      .update(
        `{"keytype":"ed25519","keyval":{"public":"${RFC_PUBLIC}"},"scheme":"ed25519"}`,
      )
      .digest('hex');
    expect(keyId(key)).toBe(expected);
    expect(rfcSigner().keyid).toBe(expected);
  });

  it('reproduces the RFC 8032 known-answer signature', async () => {
    const signer = rfcSigner();
    expect(signer.publicKey.keyval.public).toBe(RFC_PUBLIC);
    const signature = Buffer.from(await signer.sign(new Uint8Array())).toString(
      'hex',
    );
    expect(signature).toBe(RFC_SIGNATURE);
    expect(
      verifySignature(signer.publicKey, new Uint8Array(), RFC_SIGNATURE),
    ).toBe(true);
  });

  it('round-trips raw public keys and PKCS#8 private keys', () => {
    const signer = InMemorySigner.generate();
    const restored = InMemorySigner.fromPkcs8(signer.exportPkcs8());
    expect(restored.keyid).toBe(signer.keyid);
    const raw = rawPublicKey(publicKeyObject(signer.publicKey));
    expect(raw.length).toBe(32);
    expect(tufKeyFromRaw(raw)).toEqual(signer.publicKey);
  });

  it('rejects malformed or foreign keys', () => {
    expect(() => tufKeyFromRaw(new Uint8Array(31))).toThrow();
    expect(() =>
      publicKeyObject({
        ...tufKeyFromRaw(new Uint8Array(32)),
        keyval: { public: 'AB'.repeat(32) },
      }),
    ).toThrow();
    expect(() =>
      publicKeyObject({
        keytype: 'rsa',
        scheme: 'rsassa-pss-sha256',
        keyval: { public: '00' },
      } as unknown as TufKey),
    ).toThrow();
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    expect(() => new InMemorySigner(ec.privateKey)).toThrow();
    expect(() => rawPublicKey(createPublicKey(ec.privateKey))).toThrow();
  });

  it('never serialises the private key', () => {
    const signer = InMemorySigner.generate();
    const json = JSON.stringify(signer);
    expect(JSON.parse(json)).toEqual({
      keyid: signer.keyid,
      publicKey: signer.publicKey,
    });
    const seed = signer.exportPkcs8().subarray(16).toString('hex');
    expect(json).not.toContain(seed);
  });

  it('verifies signatures and rejects tampering or malformed hex', async () => {
    const signer = InMemorySigner.generate();
    const other = InMemorySigner.generate();
    const message = Buffer.from('hello');
    const sig = Buffer.from(await signer.sign(message)).toString('hex');
    expect(verifySignature(signer.publicKey, message, sig)).toBe(true);
    expect(verifySignature(signer.publicKey, Buffer.from('hellO'), sig)).toBe(
      false,
    );
    expect(verifySignature(other.publicKey, message, sig)).toBe(false);
    expect(verifySignature(signer.publicKey, message, sig.toUpperCase())).toBe(
      false,
    );
    expect(verifySignature(signer.publicKey, message, sig.slice(2))).toBe(
      false,
    );
    expect(verifySignature(signer.publicKey, message, '')).toBe(false);
    const flipped = (sig[0] === '0' ? '1' : '0') + sig.slice(1);
    expect(verifySignature(signer.publicKey, message, flipped)).toBe(false);
  });
});

describe('expiry format', () => {
  it('uses second precision with a literal Z', () => {
    expect(formatExpiry(new Date('2026-01-02T03:04:05.678Z'))).toBe(
      '2026-01-02T03:04:05Z',
    );
    expect(parseExpiry('2026-01-02T03:04:05Z').toISOString()).toBe(
      '2026-01-02T03:04:05.000Z',
    );
    for (const bad of [
      '2026-01-02T03:04:05.000Z',
      '2026-01-02 03:04:05Z',
      '2026-01-02T03:04:05+00:00',
      '',
    ])
      expect(() => parseExpiry(bad)).toThrow();
  });
});

describe('threshold signatures', () => {
  const signed = { _type: 'targets', version: 1 };

  async function setup(count: number) {
    const signers = Array.from({ length: count }, () =>
      InMemorySigner.generate(),
    );
    const keys = Object.fromEntries(signers.map((s) => [s.keyid, s.publicKey]));
    return { signers, keys, keyids: signers.map((s) => s.keyid) };
  }

  it('counts distinct valid signatures from authorised keys', async () => {
    const { signers, keys, keyids } = await setup(3);
    const role = { keyids, threshold: 2 };
    expect(
      verifyThreshold(
        await signEnvelope(signed, signers.slice(0, 2)),
        keys,
        role,
      ),
    ).toBe(true);
    expect(
      verifyThreshold(await signEnvelope(signed, signers), keys, role),
    ).toBe(true);
    expect(
      verifyThreshold(
        await signEnvelope(signed, signers.slice(0, 1)),
        keys,
        role,
      ),
    ).toBe(false);
  });

  it('never counts a duplicated signature twice', async () => {
    const { signers, keys, keyids } = await setup(2);
    const envelope = await signEnvelope(signed, signers.slice(0, 1));
    const duplicated: Envelope<unknown> = {
      signed,
      signatures: [envelope.signatures[0]!, envelope.signatures[0]!],
    };
    expect(verifyThreshold(duplicated, keys, { keyids, threshold: 2 })).toBe(
      false,
    );
    expect(verifyThreshold(duplicated, keys, { keyids, threshold: 1 })).toBe(
      true,
    );
  });

  it('ignores signatures from keys not assigned to the role', async () => {
    const { signers, keys, keyids } = await setup(2);
    const outsider = InMemorySigner.generate();
    const allKeys = { ...keys, [outsider.keyid]: outsider.publicKey };
    const envelope = await signEnvelope(signed, [signers[0]!, outsider]);
    expect(verifyThreshold(envelope, allKeys, { keyids, threshold: 2 })).toBe(
      false,
    );
    // Unknown keyid with no key material at all.
    const unknown: Envelope<unknown> = {
      signed,
      signatures: [
        ...envelope.signatures,
        { keyid: 'f'.repeat(64), sig: envelope.signatures[0]!.sig },
      ],
    };
    expect(
      verifyThreshold(unknown, allKeys, {
        keyids: [...keyids, 'f'.repeat(64)],
        threshold: 2,
      }),
    ).toBe(false);
  });

  it('rejects keys whose keyid does not match their content', async () => {
    const { signers, keyids } = await setup(2);
    const attacker = InMemorySigner.generate();
    // The role lists keyids[1], but the key material stored under that id is the attacker's.
    const keys = {
      [keyids[0]!]: signers[0]!.publicKey,
      [keyids[1]!]: attacker.publicKey,
    };
    const forged = await signEnvelope(signed, [signers[0]!, attacker]);
    forged.signatures[1] = {
      keyid: keyids[1]!,
      sig: forged.signatures[1]!.sig,
    };
    expect(verifyThreshold(forged, keys, { keyids, threshold: 2 })).toBe(false);
  });

  it('rejects invalid signatures and nonsensical thresholds', async () => {
    const { signers, keys, keyids } = await setup(1);
    const envelope = await signEnvelope(signed, signers);
    const tampered = {
      signed: { ...signed, version: 2 },
      signatures: envelope.signatures,
    };
    expect(verifyThreshold(tampered, keys, { keyids, threshold: 1 })).toBe(
      false,
    );
    expect(verifyThreshold(envelope, keys, { keyids, threshold: 0 })).toBe(
      false,
    );
    expect(verifyThreshold(envelope, keys, { keyids, threshold: 1.5 })).toBe(
      false,
    );
    expect(verifyThreshold(envelope, keys, undefined as never)).toBe(false);
    expect(
      verifyThreshold(envelope, undefined as never, { keyids, threshold: 1 }),
    ).toBe(false);
    const weirdKeys = {
      [keyids[0]!]: {
        keytype: 'ed25519',
        scheme: 'ed25519',
        keyval: { public: 1.5 },
      } as never,
    };
    expect(verifyThreshold(envelope, weirdKeys, { keyids, threshold: 1 })).toBe(
      false,
    );
  });

  it('deduplicates signers and merges extra signatures for offline ceremonies', async () => {
    const { signers, keys, keyids } = await setup(3);
    const envelope = await signEnvelope(signed, [signers[0]!, signers[0]!]);
    expect(envelope.signatures).toHaveLength(1);
    const merged = await addSignatures(envelope, [signers[0]!, signers[1]!]);
    expect(merged.signatures.map((s) => s.keyid)).toEqual([
      signers[0]!.keyid,
      signers[1]!.keyid,
    ]);
    expect(verifyThreshold(merged, keys, { keyids, threshold: 2 })).toBe(true);
  });

  it('signs over canonical bytes, independent of key order in the serialized file', async () => {
    const { signers, keys, keyids } = await setup(1);
    const envelope = await signEnvelope(
      { b: 1, a: 'x', _type: 'targets' },
      signers,
    );
    const reparsed = JSON.parse(
      JSON.stringify({
        signatures: envelope.signatures,
        signed: { a: 'x', _type: 'targets', b: 1 },
      }),
    );
    expect(verifyThreshold(reparsed, keys, { keyids, threshold: 1 })).toBe(
      true,
    );
    expect(serializeEnvelope(envelope).toString()).toBe(
      canonicalJsonText(envelope),
    );
  });

  it('validates root thresholds when building', () => {
    const key = InMemorySigner.generate().publicKey;
    const role = { keys: [key], threshold: 1 };
    const roles = {
      root: role,
      targets: role,
      snapshot: role,
      timestamp: role,
    };
    expect(() =>
      buildRoot({
        version: 1,
        expires: new Date(),
        roles: { ...roles, root: { keys: [key], threshold: 2 } },
      }),
    ).toThrow();
    expect(() =>
      buildRoot({
        version: 1,
        expires: new Date(),
        roles: { ...roles, timestamp: { keys: [key], threshold: 0 } },
      }),
    ).toThrow();
    const root = buildRoot({
      version: 1,
      expires: new Date('2030-01-01T00:00:00Z'),
      roles,
    });
    expect(root.consistent_snapshot).toBe(true);
    expect(root.expires).toBe('2030-01-01T00:00:00Z');
    expect(Object.keys(root.keys)).toEqual([keyId(key)]);
  });
});

describe('signed documents', () => {
  it('verifies with any trusted key and checks the document type', async () => {
    const signer = InMemorySigner.generate();
    const other = InMemorySigner.generate();
    const envelope = await signDocument(
      { _type: 'nexus-licence-lease', spec: 1, product: 'studio-lite' },
      signer,
    );
    expect(
      verifyDocument(
        envelope,
        [other.publicKey, signer.publicKey],
        'nexus-licence-lease',
      ),
    ).toBe(true);
    expect(
      verifyDocument(envelope, [other.publicKey], 'nexus-licence-lease'),
    ).toBe(false);
    expect(
      verifyDocument(envelope, [signer.publicKey], 'nexus-release-manifest'),
    ).toBe(false);
    const tampered = {
      ...envelope,
      signed: { ...envelope.signed, product: 'xenon' },
    };
    expect(
      verifyDocument(tampered, [signer.publicKey], 'nexus-licence-lease'),
    ).toBe(false);
    expect(
      verifyDocument(
        { signed: envelope.signed, signatures: 'nope' } as never,
        [signer.publicKey],
        'nexus-licence-lease',
      ),
    ).toBe(false);
    expect(
      verifyDocument(null as never, [signer.publicKey], 'nexus-licence-lease'),
    ).toBe(false);
    // A signature carrying the trusted keyid but made by another key is rejected.
    const forged = await signDocument(envelope.signed, other);
    forged.signatures[0]!.keyid = signer.keyid;
    expect(
      verifyDocument(forged, [signer.publicKey], 'nexus-licence-lease'),
    ).toBe(false);
  });
});
