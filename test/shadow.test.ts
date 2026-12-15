import { describe, it, expect } from 'vitest';
import {
  SHADOW_SIGNATURE_BYTES,
  commitmentMessage,
  destroyShadowKey,
  generateShadowKey,
  rotationMessage,
  shadowPublicKeyFromSecret,
  shadowSign,
  verifyShadowSignature,
  bytesToHex,
} from '../src/index.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { seed48 } from './helpers.js';

const A = 'aa'.repeat(32);
const B = 'bb'.repeat(32);
const C = 'cc'.repeat(32);
const D = 'dd'.repeat(32);

describe('shadow keys', () => {
  const kp = generateShadowKey(seed48(7));

  it('has FIPS 205 128f sizes', () => {
    expect(kp.publicKey.length).toBe(32);
    expect(kp.secretKey.length).toBe(64);
  });
  it('is deterministic from seed and random without', () => {
    expect(generateShadowKey(seed48(7)).publicKey).toEqual(kp.publicKey);
    expect(generateShadowKey().publicKey).not.toEqual(generateShadowKey().publicKey);
  });
  it('rejects wrong seed length', () => {
    expect(() => generateShadowKey(new Uint8Array(32))).toThrow();
  });
  it('derives public key from secret key', () => {
    expect(shadowPublicKeyFromSecret(kp.secretKey)).toEqual(kp.publicKey);
    expect(() => shadowPublicKeyFromSecret(new Uint8Array(32))).toThrow();
  });
  it('destroyShadowKey zeroises the secret', () => {
    const k = generateShadowKey(seed48(9));
    destroyShadowKey(k);
    expect(k.secretKey.every((x) => x === 0)).toBe(true);
  });
});

describe('binding messages and domain separation', () => {
  it('commit and rotate messages have distinct domain prefixes', () => {
    const c = new TextDecoder().decode(commitmentMessage(A, B).slice(0, 25));
    const r = new TextDecoder().decode(rotationMessage(A, B, C, D).slice(0, 25));
    expect(c).toBe('nostr-pq-shadow/v1/commit');
    expect(r).toBe('nostr-pq-shadow/v1/rotate');
    expect(commitmentMessage(A, B).length).toBe(26 + 64);
    expect(rotationMessage(A, B, C, D).length).toBe(26 + 128);
  });
  it('rejects malformed hex inputs', () => {
    expect(() => commitmentMessage('aa', B)).toThrow();
    expect(() => commitmentMessage(A, 'zz'.repeat(32))).toThrow();
    expect(() => rotationMessage(A, B, C, 'dd')).toThrow();
  });
});

describe('shadow signatures', () => {
  const kp = generateShadowKey(seed48(3));
  const pub = bytesToHex(kp.publicKey);
  const msg = commitmentMessage(A, pub);
  const sig = shadowSign(msg, kp.secretKey);

  it('round-trips and has expected size', () => {
    expect(sig.length).toBe(SHADOW_SIGNATURE_BYTES);
    expect(verifyShadowSignature(sig, msg, kp.publicKey)).toBe(true);
  });
  it('detects tampered message and signature', () => {
    const m2 = msg.slice();
    m2[m2.length - 1] ^= 1;
    expect(verifyShadowSignature(sig, m2, kp.publicKey)).toBe(false);
    const s2 = sig.slice();
    s2[100] ^= 1;
    expect(verifyShadowSignature(s2, msg, kp.publicKey)).toBe(false);
  });
  it('rejects wrong key', () => {
    expect(verifyShadowSignature(sig, msg, generateShadowKey(seed48(4)).publicKey)).toBe(false);
  });
  it('is bound to the library context (no context-free or foreign-context reuse)', () => {
    const raw = slh_dsa_sha2_128f.sign(msg, kp.secretKey);
    expect(verifyShadowSignature(raw, msg, kp.publicKey)).toBe(false);
    expect(slh_dsa_sha2_128f.verify(sig, msg, kp.publicKey)).toBe(false);
  });
  it('a commit signature does not verify as a rotation message', () => {
    const rot = rotationMessage(A, B, pub, D);
    expect(verifyShadowSignature(sig, rot, kp.publicKey)).toBe(false);
  });
  it('returns false (never throws) on malformed inputs', () => {
    expect(verifyShadowSignature(sig.slice(1), msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature(sig, msg, kp.publicKey.slice(1))).toBe(false);
    expect(verifyShadowSignature('x' as any, msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature(sig, null as any, kp.publicKey)).toBe(false);
  });
  it('shadowSign validates inputs', () => {
    expect(() => shadowSign(msg, new Uint8Array(32))).toThrow();
    expect(() => shadowSign('m' as any, kp.secretKey)).toThrow();
  });
});
