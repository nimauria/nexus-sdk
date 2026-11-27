import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { keyId, rawPublicKey, tufKeyFromRaw } from '@nimauria/nexus-tuf';
import {
  InstallationKey,
  checkResponseSignature,
  endpointKey,
  parseEndpoints,
  parseSignatureParams,
  responseSigningMessage,
} from '../src/lockdown.ts';

describe('lockdown (client)', () => {
  it('signs requests with an installation key whose id is the TUF key id', () => {
    const key = InstallationKey.generate();
    expect(InstallationKey.fromPkcs8(key.pkcs8()).keyId).toBe(key.keyId);
    const header = key.signatureHeader(
      'POST',
      new URL('https://nexus.test/api/x?q=1'),
      Buffer.from('{}'),
      1700000000,
      'abcdefghijklmnopqrstuv',
    );
    const params = parseSignatureParams(header)!;
    expect(params).toMatchObject({
      keyid: key.keyId,
      ts: '1700000000',
      nonce: 'abcdefghijklmnopqrstuv',
    });
    expect(params.sig).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(
      () => new InstallationKey(generateKeyPairSync('x25519').privateKey),
    ).toThrow(TypeError);
  });

  it('verifies response signatures and rejects replays, alterations and unknown keys', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const tufKey = tufKeyFromRaw(rawPublicKey(publicKey));
    const nonce = randomBytes(16).toString('base64url');
    const body = Buffer.from('{"status":"up_to_date"}');
    const sig = sign(
      null,
      Buffer.from(responseSigningMessage(200, nonce, 1700000000, body)),
      privateKey,
    ).toString('base64url');
    const keyid = keyId(tufKey);
    const header = `keyid=${keyid},ts=1700000000,sig=${sig}`;
    expect(checkResponseSignature(header, 200, nonce, body, [tufKey])).toEqual({
      ok: true,
      keyid,
      ts: 1700000000,
    });
    expect(
      checkResponseSignature(header, 200, 'x'.repeat(22), body, [tufKey]),
    ).toEqual({ ok: false, reason: 'bad_signature' });
    expect(
      checkResponseSignature(
        header,
        200,
        nonce,
        Buffer.from('{"status":"blocked"}'),
        [tufKey],
      ),
    ).toEqual({ ok: false, reason: 'bad_signature' });
    expect(checkResponseSignature(header, 201, nonce, body, [tufKey])).toEqual({
      ok: false,
      reason: 'bad_signature',
    });
    expect(checkResponseSignature(header, 200, nonce, body, [])).toEqual({
      ok: false,
      reason: 'unknown_key',
    });
    expect(checkResponseSignature(null, 200, nonce, body, [tufKey])).toEqual({
      ok: false,
      reason: 'missing',
    });
    expect(
      checkResponseSignature('garbage', 200, nonce, body, [tufKey]),
    ).toEqual({ ok: false, reason: 'malformed' });
  });

  it('parses the signed endpoints document and compares endpoints by origin and path', () => {
    const doc = Buffer.from(
      JSON.stringify({
        _type: 'nexus-endpoints',
        version: 2,
        product: 'p',
        api: ['https://a.test/'],
        downloads: ['https://cdn.test'],
        pins: [],
      }),
    );
    expect(parseEndpoints(doc, 'p').version).toBe(2);
    expect(() => parseEndpoints(doc, 'other')).toThrow();
    expect(endpointKey('https://A.test/')).toBe(endpointKey('https://a.test'));
    expect(endpointKey('https://a.test/nexus')).not.toBe(
      endpointKey('https://a.test'),
    );
  });
});
