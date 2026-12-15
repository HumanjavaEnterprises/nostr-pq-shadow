import { describe, it, expect } from 'vitest';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  SHADOW_ALGORITHM,
  SHADOW_SIGNATURE_BYTES,
  ZERO_ID,
  commitmentMessage,
  deriveShadowSeed,
  destroyShadowKey,
  generateShadowKey,
  getShadowAlgorithm,
  revocationMessage,
  rotationMessage,
  shadowContext,
  shadowKeyFromRoot,
  shadowKeyFromSeed,
  shadowPublicKeyFromSecret,
  shadowSign,
  verifyShadowSignature,
  bytesToHex,
} from '../src/index.js';
import { root32, shadowKey } from './helpers.js';

const A = 'aa'.repeat(32);
const B = 'bb'.repeat(32);
const C = 'cc'.repeat(32);
const D = 'dd'.repeat(32);

describe('shadow keys', () => {
  const kp = shadowKey(7);

  it('has FIPS 205 128s sizes', () => {
    expect(SHADOW_ALGORITHM).toBe('slh-dsa-sha2-128s');
    expect(kp.publicKey.length).toBe(32);
    expect(kp.secretKey.length).toBe(64);
  });
  it('generateShadowKey returns an independent random root and its keypair', () => {
    const g = generateShadowKey();
    expect(g.root.length).toBe(32);
    expect(shadowKeyFromRoot(g.root).publicKey).toEqual(g.keypair.publicKey);
    expect(generateShadowKey().root).not.toEqual(g.root);
  });
  it('root to keygen known-answer vector (HKDF-SHA256, algorithm-bound salt)', () => {
    // Seed cross-checked against node:crypto hkdfSync.
    expect(bytesToHex(deriveShadowSeed(root32(1)))).toBe(
      '1e2e361014082331164a05a70d2da381867abeb50acc5436c87fa38337e1c2d2b9229d23a55964131e2033e20435ec2c',
    );
    expect(bytesToHex(shadowKeyFromRoot(root32(1)).publicKey)).toBe(
      'b9229d23a55964131e2033e20435ec2cf6dc5be4f36675e80d0681af03e16274',
    );
  });
  it('rejects wrong root and seed lengths', () => {
    expect(() => shadowKeyFromRoot(new Uint8Array(31))).toThrow();
    expect(() => shadowKeyFromSeed(new Uint8Array(32))).toThrow();
  });
  it('derives public key from secret key', () => {
    expect(shadowPublicKeyFromSecret(kp.secretKey)).toEqual(kp.publicKey);
    expect(() => shadowPublicKeyFromSecret(new Uint8Array(32))).toThrow();
  });
  it('destroyShadowKey zeroises the secret and the root', () => {
    const k = shadowKey(9);
    destroyShadowKey(k);
    expect(k.secretKey.every((x) => x === 0)).toBe(true);
    const g = generateShadowKey();
    destroyShadowKey(g);
    expect(g.root.every((x) => x === 0)).toBe(true);
    expect(g.keypair.secretKey.every((x) => x === 0)).toBe(true);
  });
  it('registry: 128f is known but disabled, unknown names rejected', () => {
    expect(getShadowAlgorithm('slh-dsa-sha2-128s').sigBytes).toBe(7856);
    expect(() => getShadowAlgorithm('slh-dsa-sha2-128f')).toThrow(/unsupported algorithm/);
    expect(() => getShadowAlgorithm('ml-dsa-44')).toThrow(/unsupported algorithm/);
    expect(() => getShadowAlgorithm('__proto__')).toThrow(/unsupported algorithm/);
  });
});

describe('binding messages and domain separation', () => {
  it('uses per-purpose v2 prefixes and contexts', () => {
    expect(shadowContext('commit')).toBe('nostr-pq-shadow/v2/commit');
    expect(shadowContext('rotate')).toBe('nostr-pq-shadow/v2/rotate');
    expect(shadowContext('revoke')).toBe('nostr-pq-shadow/v2/revoke');
    expect(() => shadowContext('other' as any)).toThrow();
    const dec = (b: Uint8Array) => new TextDecoder().decode(b.slice(0, 25));
    expect(dec(commitmentMessage(A, B))).toBe('nostr-pq-shadow/v2/commit');
    expect(dec(rotationMessage(A, B, C, D, ZERO_ID, 1))).toBe('nostr-pq-shadow/v2/rotate');
    expect(dec(revocationMessage(A, B))).toBe('nostr-pq-shadow/v2/revoke');
  });
  it('commit message binds the algorithm name as a length-prefixed field', () => {
    const m = commitmentMessage(A, B);
    expect(m[26]).toBe(17);
    expect(new TextDecoder().decode(m.slice(27, 44))).toBe('slh-dsa-sha2-128s');
    expect(m.length).toBe(26 + 1 + 17 + 64);
    expect(() => commitmentMessage(A, B, 'slh-dsa-sha2-128f')).toThrow(/unsupported/);
  });
  it('rotation message carries prev and created_at (u64 BE)', () => {
    const m = rotationMessage(A, B, C, D, ZERO_ID, 0x0102030405);
    expect(m.length).toBe(26 + 160 + 8);
    expect([...m.slice(-8)]).toEqual([0, 0, 0, 1, 2, 3, 4, 5]);
    expect(() => rotationMessage(A, B, C, D, ZERO_ID, -1)).toThrow();
    expect(() => rotationMessage(A, B, C, D, ZERO_ID, 1.5)).toThrow();
  });
  it('revocation message defaults replacement to zeros', () => {
    expect(revocationMessage(A, B)).toEqual(revocationMessage(A, B, ZERO_ID));
    expect(revocationMessage(A, B).length).toBe(26 + 96);
  });
  it('rejects malformed hex inputs', () => {
    expect(() => commitmentMessage('aa', B)).toThrow();
    expect(() => commitmentMessage(A, 'zz'.repeat(32))).toThrow();
    expect(() => rotationMessage(A, B, C, 'dd', ZERO_ID, 1)).toThrow();
  });
});

describe('shadow signatures', () => {
  const kp = shadowKey(3);
  const pub = bytesToHex(kp.publicKey);
  const msg = commitmentMessage(A, pub);
  const sig = shadowSign('commit', msg, kp.secretKey);

  it('round-trips and has the 128s size', () => {
    expect(sig.length).toBe(SHADOW_SIGNATURE_BYTES);
    expect(sig.length).toBe(7856);
    expect(verifyShadowSignature('commit', sig, msg, kp.publicKey)).toBe(true);
  });
  it('is deterministic', () => {
    expect(shadowSign('commit', msg, kp.secretKey)).toEqual(sig);
  });
  it('known-answer vector: fixed root and message give a fixed signature hash', () => {
    const k = shadowKeyFromRoot(root32(1));
    const s = shadowSign('commit', utf8ToBytes('nostr-pq-shadow test vector'), k.secretKey);
    expect(bytesToHex(sha256(s))).toBe('e0fd634f2572670f6e79b4553ff7a9ae91eb903d74c88f7e8dd0a4b87f6be689');
  });
  it('a signature for one purpose fails under every other purpose', () => {
    for (const p of ['commit', 'rotate', 'revoke'] as const) {
      const s = p === 'commit' ? sig : shadowSign(p, msg, kp.secretKey);
      for (const q of ['commit', 'rotate', 'revoke'] as const) {
        expect(verifyShadowSignature(q, s, msg, kp.publicKey)).toBe(p === q);
      }
    }
  });
  it('a v1 context signature fails under v2, and no-context signatures fail', () => {
    const v1 = slh_dsa_sha2_128s.sign(msg, kp.secretKey, { context: utf8ToBytes('nostr-pq-shadow/v1') });
    expect(verifyShadowSignature('commit', v1, msg, kp.publicKey)).toBe(false);
    const raw = slh_dsa_sha2_128s.sign(msg, kp.secretKey);
    expect(verifyShadowSignature('commit', raw, msg, kp.publicKey)).toBe(false);
    expect(slh_dsa_sha2_128s.verify(sig, msg, kp.publicKey)).toBe(false);
  });
  it('changing the algorithm field in the message breaks the signature', () => {
    const m2 = msg.slice();
    m2[27 + 16] ^= 1; // last byte of "slh-dsa-sha2-128s"
    expect(verifyShadowSignature('commit', sig, m2, kp.publicKey)).toBe(false);
  });
  it('detects tampered message, signature and wrong key', () => {
    const m2 = msg.slice();
    m2[m2.length - 1] ^= 1;
    expect(verifyShadowSignature('commit', sig, m2, kp.publicKey)).toBe(false);
    const s2 = sig.slice();
    s2[100] ^= 1;
    expect(verifyShadowSignature('commit', s2, msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature('commit', sig, msg, shadowKey(4).publicKey)).toBe(false);
  });
  it('returns false (never throws) on malformed inputs', () => {
    expect(verifyShadowSignature('commit', sig.slice(1), msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature('commit', sig, msg, kp.publicKey.slice(1))).toBe(false);
    expect(verifyShadowSignature('commit', 'x' as any, msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature('commit', sig, null as any, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature('nope' as any, sig, msg, kp.publicKey)).toBe(false);
    expect(verifyShadowSignature('commit', sig, msg, kp.publicKey, 'slh-dsa-sha2-128f')).toBe(false);
  });
  it('shadowSign validates inputs', () => {
    expect(() => shadowSign('commit', msg, new Uint8Array(32))).toThrow();
    expect(() => shadowSign('commit', 'm' as any, kp.secretKey)).toThrow();
    expect(() => shadowSign('bad' as any, msg, kp.secretKey)).toThrow();
  });
  it('keygen and sign fit a loose time budget (sanity only)', () => {
    const t = Date.now();
    const k = shadowKey(5);
    shadowSign('commit', msg, k.secretKey);
    expect(Date.now() - t).toBeLessThan(8000);
  });
});
