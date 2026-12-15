import { describe, it, expect } from 'vitest';
import {
  KIND_SHADOW_ROTATION,
  ZERO_ID,
  createCommitment,
  createRotation,
  eventByteLength,
  getPublicKeyHex,
  resolveRotations,
  verifyRotation,
  verifyRotationChain,
} from '../src/index.js';
import { nsec, resign, shadowKey } from './helpers.js';

const oldSk = nsec(10);
const newSk = nsec(11);
const shadow = shadowKey(10);
const commitment = createCommitment({ nostrSecretKey: oldSk, shadowSecretKey: shadow.secretKey, createdAt: 1 });
const rotation = createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk, createdAt: 2 });

describe('shadow-authorised rotation', () => {
  it('round-trips and is under 12KB', () => {
    expect(rotation.kind).toBe(KIND_SHADOW_ROTATION);
    expect(rotation.pubkey).toBe(getPublicKeyHex(newSk));
    expect(eventByteLength(rotation)).toBeLessThan(12_000);
    const r = verifyRotation(rotation, commitment);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.oldPubkey).toBe(getPublicKeyHex(oldSk));
      expect(r.value.newPubkey).toBe(getPublicKeyHex(newSk));
      expect(r.value.commitmentId).toBe(commitment.id);
      expect(r.value.prev).toBe(ZERO_ID);
      expect(r.value.createdAt).toBe(2);
    }
  });
  it('refuses to create with the wrong shadow key, same key or invalid commitment', () => {
    expect(() =>
      createRotation({ commitment, shadowSecretKey: shadowKey(99).secretKey, newNostrSecretKey: newSk }),
    ).toThrow(/does not match/);
    expect(() => createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: oldSk })).toThrow();
    expect(() =>
      createRotation({ commitment: { ...commitment, sig: '00'.repeat(64) }, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk }),
    ).toThrow(/commitment invalid/);
    expect(() =>
      createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk, prev: 'xy' }),
    ).toThrow();
  });
  it('rejects against a different commitment', () => {
    const other = createCommitment({ nostrSecretKey: nsec(12), shadowSecretKey: shadow.secretKey, createdAt: 1 });
    expect(verifyRotation(rotation, other).ok).toBe(false);
  });
  it('rejects a tampered created_at even when re-signed by the new key', () => {
    expect(verifyRotation(resign(rotation, (c) => (c.created_at = 3), newSk), commitment)).toEqual({
      ok: false,
      reason: 'invalid shadow signature',
    });
  });
  it('rejects a wrong prev', () => {
    const bad = resign(rotation, (c) => (c.tags[2][1] = 'ab'.repeat(32)), newSk);
    expect(verifyRotation(bad, commitment)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects a shadow signature redirected to another new key', () => {
    const attacker = nsec(66);
    const stolen = resign(rotation, (c) => (c.pubkey = getPublicKeyHex(attacker)), attacker);
    expect(verifyRotation(stolen, commitment)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects tampered or extra tags and wrong kind', () => {
    for (const i of [0, 1, 3]) {
      expect(verifyRotation(resign(rotation, (c) => (c.tags[i][1] = 'ab'.repeat(32)), newSk), commitment).ok).toBe(false);
    }
    expect(verifyRotation(resign(rotation, (c) => c.tags.push(['p', 'ab'.repeat(32)]), newSk), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => c.tags.splice(2, 1), newSk), commitment).ok).toBe(false);
    expect(verifyRotation(resign(rotation, (c) => (c.kind = 1340), newSk), commitment).ok).toBe(false);
  });
  it('rejects a commitment shadow signature replayed as rotation authority', () => {
    const commitSig = commitment.tags.find((t) => t[0] === 'shadow-sig')![1];
    const bad = resign(rotation, (c) => (c.tags[4][1] = commitSig), newSk);
    expect(verifyRotation(bad, commitment)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects broken event signature and garbage', () => {
    expect(verifyRotation({ ...rotation, sig: '11'.repeat(64) }, commitment).ok).toBe(false);
    expect(verifyRotation(null, commitment).ok).toBe(false);
    expect(verifyRotation(rotation, null).ok).toBe(false);
  });
});

describe('resolveRotations (equivocation)', () => {
  const otherNew = nsec(13);
  const rival = createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: otherNew, createdAt: 2 });

  it('a single rotation resolves', () => {
    const r = resolveRotations({ commitment, candidates: [rotation] });
    expect(r.status).toBe('rotated');
  });
  it('the same rotation twice is deduplicated', () => {
    const r = resolveRotations({ commitment, candidates: [rotation, rotation, JSON.parse(JSON.stringify(rotation))] });
    expect(r.status === 'rotated' && r.rotation.eventId).toBe(rotation.id);
  });
  it('two rotations to different new keys are equivocation in either order', () => {
    expect(resolveRotations({ commitment, candidates: [rotation, rival] })).toEqual({ status: 'equivocation' });
    expect(resolveRotations({ commitment, candidates: [rival, rotation] })).toEqual({ status: 'equivocation' });
  });
  it('the same new key published twice resolves the same way in either order', () => {
    const again = createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newSk, createdAt: 9 });
    const a = resolveRotations({ commitment, candidates: [rotation, again] });
    const b = resolveRotations({ commitment, candidates: [again, rotation] });
    expect(a).toEqual(b);
    expect(a.status).toBe('rotated');
  });
  it('ignores invalid candidates; none when nothing valid', () => {
    expect(resolveRotations({ commitment, candidates: [null, { ...rival, sig: '00'.repeat(64) }, rotation] }).status).toBe('rotated');
    expect(resolveRotations({ commitment, candidates: [] })).toEqual({ status: 'none' });
  });
  it('more than 256 candidates is conflicts-unknown', () => {
    expect(resolveRotations({ commitment, candidates: new Array(257).fill(rotation) })).toEqual({ status: 'conflicts-unknown' });
  });
});

describe('verifyRotationChain', () => {
  // k0 -> k1 -> k2 -> k3, each key committing its own shadow key before rotating on.
  const keys = [nsec(30), nsec(31), nsec(32), nsec(33)];
  const shadows = [shadowKey(30), shadowKey(31), shadowKey(32)];
  const commits = shadows.map((s, i) => createCommitment({ nostrSecretKey: keys[i], shadowSecretKey: s.secretKey, createdAt: 10 }));
  const rots: ReturnType<typeof createRotation>[] = [];
  let prev = ZERO_ID;
  for (let i = 0; i < 3; i++) {
    const r = createRotation({ commitment: commits[i], shadowSecretKey: shadows[i].secretKey, newNostrSecretKey: keys[i + 1], prev, createdAt: 20 + i });
    rots.push(r);
    prev = r.id;
  }

  it('a chain of 3 passes, in any input order', () => {
    const r = verifyRotationChain({ commitment: commits[0], rotations: [rots[2], rots[0], rots[1]], commitments: commits.slice(1) });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.links.map((l) => l.eventId)).toEqual(rots.map((x) => x.id));
      expect(r.value.finalPubkey).toBe(getPublicKeyHex(keys[3]));
    }
  });
  it('depth over maxDepth is invalid', () => {
    expect(verifyRotationChain({ commitment: commits[0], rotations: rots, commitments: commits.slice(1), maxDepth: 2 }).ok).toBe(false);
  });
  it('a gap (missing middle link) is invalid, not partial', () => {
    expect(verifyRotationChain({ commitment: commits[0], rotations: [rots[0], rots[2]], commitments: commits.slice(1) }).ok).toBe(false);
  });
  it('a wrong prev is invalid', () => {
    const badPrev = createRotation({ commitment: commits[1], shadowSecretKey: shadows[1].secretKey, newNostrSecretKey: keys[2], prev: 'ab'.repeat(32), createdAt: 21 });
    expect(verifyRotationChain({ commitment: commits[0], rotations: [rots[0], badPrev], commitments: commits.slice(1, 2) }).ok).toBe(false);
  });
  it('a fork (two rotations with the same prev) is invalid', () => {
    const fork = createRotation({ commitment: commits[0], shadowSecretKey: shadows[0].secretKey, newNostrSecretKey: nsec(40), createdAt: 20 });
    expect(verifyRotationChain({ commitment: commits[0], rotations: [rots[0], fork] })).toEqual({ ok: false, reason: 'fork' });
  });
  it('a single rotation without extra commitments passes', () => {
    expect(verifyRotationChain({ commitment: commits[0], rotations: [rots[0]] }).ok).toBe(true);
    expect(verifyRotationChain({ commitment: commits[0], rotations: [] }).ok).toBe(false);
  });
});
