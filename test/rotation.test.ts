import { describe, it, expect } from 'vitest';
import {
  KIND_SHADOW_ROTATION,
  createCommitment,
  createRotation,
  generateShadowKey,
  getPublicKeyHex,
  signEvent,
  verifyRotation,
  type NostrEvent,
} from '../src/index.js';
import { nsec, seed48 } from './helpers.js';

const oldSk = nsec(10);
const newSk = nsec(11);
const shadow = generateShadowKey(seed48(10));
const commitment = createCommitment({ nostrSecretKey: oldSk, shadowSecretKey: shadow.secretKey, createdAt: 1 });
const rotation = createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk, createdAt: 2 });

const resign = (e: NostrEvent, f: (c: NostrEvent) => void, sk = newSk): NostrEvent => {
  const c: NostrEvent = JSON.parse(JSON.stringify(e));
  f(c);
  const { id: _i, sig: _s, ...u } = c;
  return signEvent(u, sk);
};

describe('shadow-authorised rotation', () => {
  it('round-trips', () => {
    expect(rotation.kind).toBe(KIND_SHADOW_ROTATION);
    expect(rotation.pubkey).toBe(getPublicKeyHex(newSk));
    const r = verifyRotation(rotation, commitment);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.oldPubkey).toBe(getPublicKeyHex(oldSk));
      expect(r.value.newPubkey).toBe(getPublicKeyHex(newSk));
      expect(r.value.commitmentId).toBe(commitment.id);
    }
  });
  it('refuses to create with the wrong shadow key or same key', () => {
    expect(() =>
      createRotation({ commitment, shadowSecretKey: generateShadowKey(seed48(99)).secretKey, newNostrSecretKey: newSk }),
    ).toThrow(/does not match/);
    expect(() => createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: oldSk })).toThrow();
    expect(() =>
      createRotation({ commitment: { ...commitment, sig: '00'.repeat(64) }, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk }),
    ).toThrow(/commitment invalid/);
  });
  it('rejects against a different commitment', () => {
    const other = createCommitment({ nostrSecretKey: nsec(12), shadowSecretKey: shadow.secretKey, createdAt: 1 });
    expect(verifyRotation(rotation, other).ok).toBe(false);
  });
  it('rejects a shadow signature redirected to another new key (re-signed by attacker)', () => {
    const attacker = nsec(66);
    const stolen = resign(rotation, (c) => (c.pubkey = getPublicKeyHex(attacker)), attacker);
    expect(verifyRotation(stolen, commitment)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects tampered tags', () => {
    expect(verifyRotation(resign(rotation, (c) => (c.tags[0][1] = 'ab'.repeat(32))), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => (c.tags[1][1] = 'ab'.repeat(32))), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => (c.tags[2][1] = 'ab'.repeat(32))), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => c.tags.push(['p', 'ab'.repeat(32)])), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => (c.kind = 1340)), commitment).ok).toBe(false);
  });
  it('rejects a commitment shadow signature replayed as rotation authority', () => {
    const commitSig = commitment.tags.find((t) => t[0] === 'shadow-sig')![1];
    const bad = resign(rotation, (c) => (c.tags[3][1] = commitSig));
    expect(verifyRotation(bad, commitment)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects broken event signature and garbage', () => {
    expect(verifyRotation({ ...rotation, sig: '11'.repeat(64) }, commitment).ok).toBe(false);
    expect(verifyRotation(null, commitment).ok).toBe(false);
    expect(verifyRotation(rotation, null).ok).toBe(false);
  });
});
