import { describe, it, expect } from 'vitest';
import {
  KIND_SHADOW_REVOCATION,
  buildOtsAttestation,
  bytesToHex,
  createCommitment,
  createRevocation,
  getPublicKeyHex,
  resolveStanding,
  signEvent,
  verifyRevocation,
  type NostrEvent,
  type OtsVerification,
} from '../src/index.js';
import { fakeOtsProof, nsec, resign, shadowKey } from './helpers.js';

const sk = nsec(50);
const pk = getPublicKeyHex(sk);
const s1 = shadowKey(51);
const s2 = shadowKey(52);
const s3 = shadowKey(53);
const c1 = createCommitment({ nostrSecretKey: sk, shadowSecretKey: s1.secretKey, createdAt: 900 });
const c1b = createCommitment({ nostrSecretKey: sk, shadowSecretKey: s1.secretKey, createdAt: 1 });
const c2 = createCommitment({ nostrSecretKey: sk, shadowSecretKey: s2.secretKey, createdAt: 1 });
const c3 = createCommitment({ nostrSecretKey: sk, shadowSecretKey: s3.secretKey, createdAt: 1 });

const att = (e: NostrEvent) => signEvent(buildOtsAttestation({ target: e, otsProof: fakeOtsProof(e.id), pubkey: pk, createdAt: 1 }), sk);

/** Mock verifier: maps a digest (event id) to a result. Unlisted digests are invalid. */
function verifierFor(map: Record<string, OtsVerification>) {
  return ({ digest }: { digest: Uint8Array }) => map[bytesToHex(digest)] ?? { status: 'invalid' as const };
}
const at = (h: number): OtsVerification => ({ status: 'anchored', blockHeight: h, blockTime: 0 });
const policy = { qDayHeight: 1000, tipHeight: 2000 };
const cand = (e: NostrEvent) => ({ commitment: e, attestation: att(e) });

describe('resolveStanding', () => {
  it('earliest anchor height wins, regardless of created_at', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: at(200) });
    const r = await resolveStanding({ pubkey: pk, candidates: [cand(c2), cand(c1)], verifier, ...policy });
    expect(r.status === 'standing' && r.commitment.eventId).toBe(c1.id);
  });
  it('two distinct shadow keys at the same height are tied', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: at(100) });
    expect(await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c2)], verifier, ...policy })).toEqual({ status: 'tied' });
  });
  it('several commitments to the same shadow key count once, at the earliest height', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c1b.id]: at(100), [c2.id]: at(150) });
    const r = await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c1b), cand(c2)], verifier, ...policy });
    expect(r.status).toBe('standing');
    expect(r.status === 'standing' && r.commitment.shadowPubkey).toBe(bytesToHex(s1.publicKey));
  });
  it('an unchecked competitor gives conflicts-unknown', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: { status: 'unchecked' } });
    expect(await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c2)], verifier, ...policy })).toEqual({
      status: 'conflicts-unknown',
    });
  });
  it('an unchecked competitor whose claimed height is above the winner or at Q-Day does not block', async () => {
    for (const h of [101, 5000]) {
      const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: { status: 'unchecked', blockHeight: h } });
      const r = await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c2)], verifier, ...policy });
      expect(r.status === 'standing' && r.commitment.eventId).toBe(c1.id);
    }
    const low = verifierFor({ [c1.id]: at(100), [c2.id]: { status: 'unchecked', blockHeight: 100 } });
    expect((await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c2)], verifier: low, ...policy })).status).toBe('conflicts-unknown');
  });
  it('an unchecked proof for the winning shadow key itself does not block', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c1b.id]: { status: 'unchecked' } });
    const r = await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c1b)], verifier, ...policy });
    expect(r.status).toBe('standing');
  });
  it('anchors at or after qDayHeight, shallow or pending anchors do not count', async () => {
    const verifier = verifierFor({ [c1.id]: at(1000), [c2.id]: at(1995), [c3.id]: { status: 'pending' } });
    expect(await resolveStanding({ pubkey: pk, candidates: [cand(c1), cand(c2), cand(c3)], verifier, qDayHeight: 1000, tipHeight: 1999 })).toEqual({
      status: 'none',
    });
  });
  it('commitments for another pubkey are ignored', async () => {
    const other = createCommitment({ nostrSecretKey: nsec(59), shadowSecretKey: s2.secretKey, createdAt: 1 });
    const verifier = verifierFor({ [other.id]: at(50), [c1.id]: at(100) });
    const r = await resolveStanding({ pubkey: pk, candidates: [cand(other), cand(c1)], verifier, ...policy });
    expect(r.status === 'standing' && r.commitment.eventId).toBe(c1.id);
  });
  it('missing qDayHeight throws: nothing has standing without it', async () => {
    const verifier = verifierFor({ [c1.id]: at(100) });
    await expect(resolveStanding({ pubkey: pk, candidates: [cand(c1)], verifier, tipHeight: 2000 } as any)).rejects.toThrow(/qDayHeight/);
  });
  it('the result is the same under permutation', async () => {
    const verifier = verifierFor({ [c1.id]: at(300), [c2.id]: at(200), [c3.id]: at(250) });
    const list = [cand(c1), cand(c2), cand(c3)];
    const perms = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    const results = await Promise.all(perms.map((p) => resolveStanding({ pubkey: pk, candidates: p.map((i) => list[i]), verifier, ...policy })));
    for (const r of results) expect(r).toEqual(results[0]);
    expect(results[0].status === 'standing' && results[0].commitment.eventId).toBe(c2.id);
  });
  it('over 256 candidates gives conflicts-unknown', async () => {
    const verifier = verifierFor({ [c1.id]: at(100) });
    const c = cand(c1);
    expect(await resolveStanding({ pubkey: pk, candidates: new Array(257).fill(c), verifier, ...policy })).toEqual({
      status: 'conflicts-unknown',
    });
  });
});

describe('revocation (kind 1342)', () => {
  const rev = createRevocation({ commitment: c1, nostrSecretKey: sk, shadowSecretKey: s1.secretKey, replacement: c2, createdAt: 5 });

  it('is dual-signed and verifies', () => {
    expect(rev.kind).toBe(KIND_SHADOW_REVOCATION);
    expect(rev.pubkey).toBe(pk);
    const v = verifyRevocation(rev, c1);
    expect(v.ok && v.value.replacementId).toBe(c2.id);
  });
  it('refuses to create with the wrong keys or a bad replacement', () => {
    expect(() => createRevocation({ commitment: c1, nostrSecretKey: nsec(1), shadowSecretKey: s1.secretKey })).toThrow();
    expect(() => createRevocation({ commitment: c1, nostrSecretKey: sk, shadowSecretKey: s2.secretKey })).toThrow();
    expect(() => createRevocation({ commitment: c1, nostrSecretKey: sk, shadowSecretKey: s1.secretKey, replacement: c1b })).toThrow(/reuses/);
  });
  it('a revocation with only the nsec signature is rejected', () => {
    const nsecOnly = resign(rev, (c) => (c.tags = c.tags.filter((t) => t[0] !== 'shadow-sig')), sk);
    expect(verifyRevocation(nsecOnly, c1).ok).toBe(false);
    const wrongSig = resign(rev, (c) => (c.tags = c.tags.map((t) => (t[0] === 'shadow-sig' ? ['shadow-sig', c1.tags[1][1]] : t))), sk);
    expect(verifyRevocation(wrongSig, c1)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('a shadow-only revocation (authored by another key) is rejected', () => {
    const attacker = nsec(77);
    const forged = resign(rev, (c) => (c.pubkey = getPublicKeyHex(attacker)), attacker);
    expect(verifyRevocation(forged, c1)).toEqual({ ok: false, reason: 'author does not match commitment' });
  });
  it('a tampered replacement breaks the shadow signature', () => {
    const swapped = resign(rev, (c) => (c.tags = c.tags.map((t) => (t[0] === 'replacement' ? ['replacement', c3.id] : t))), sk);
    expect(verifyRevocation(swapped, c1).ok).toBe(false);
  });
  it('an anchored pre-Q-Day revocation removes standing and the replacement then stands', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: at(300), [rev.id]: at(250) });
    const r = await resolveStanding({
      pubkey: pk,
      candidates: [cand(c1), cand(c2)],
      revocations: [{ revocation: rev, attestation: att(rev) }],
      verifier,
      ...policy,
    });
    expect(r.status === 'standing' && r.commitment.eventId).toBe(c2.id);
  });
  it('a revocation anchored after Q-Day is ignored', async () => {
    const verifier = verifierFor({ [c1.id]: at(100), [c2.id]: at(300), [rev.id]: at(1000) });
    const r = await resolveStanding({
      pubkey: pk,
      candidates: [cand(c1), cand(c2)],
      revocations: [{ revocation: rev, attestation: att(rev) }],
      verifier,
      ...policy,
    });
    expect(r.status === 'standing' && r.commitment.eventId).toBe(c1.id);
  });
  it('revoking the only commitment gives revoked', async () => {
    const solo = createRevocation({ commitment: c1, nostrSecretKey: sk, shadowSecretKey: s1.secretKey, createdAt: 5 });
    const verifier = verifierFor({ [c1.id]: at(100), [solo.id]: at(150) });
    const r = await resolveStanding({ pubkey: pk, candidates: [cand(c1)], revocations: [{ revocation: solo, attestation: att(solo) }], verifier, ...policy });
    expect(r).toEqual({ status: 'revoked' });
  });
});
