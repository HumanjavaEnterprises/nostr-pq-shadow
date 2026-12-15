import { describe, it, expect, vi } from 'vitest';
import {
  KIND_OTS_ATTESTATION,
  MAX_OTS_PROOF_BYTES,
  buildOtsAttestation,
  bytesToHex,
  createCommitment,
  getPublicKeyHex,
  otsDigest,
  parseOtsAttestation,
  parseOtsProofHeader,
  signEvent,
  verifyCommitmentTimestamp,
  type OtsVerification,
} from '../src/index.js';
import { fakeOtsProof, nsec, shadowKey } from './helpers.js';

const sk = nsec(20);
const shadow = shadowKey(20);
const commitment = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, createdAt: 100 });
const proof = fakeOtsProof(commitment.id);
const attestation = signEvent(
  buildOtsAttestation({ target: commitment, otsProof: proof, pubkey: getPublicKeyHex(sk), createdAt: 101, relayHint: 'wss://r.example' }),
  sk,
);
const proofV2 = fakeOtsProof(otsDigest(commitment, { version: 2 }));
const attestationV2 = signEvent(
  buildOtsAttestation({ target: commitment, otsProof: proofV2, pubkey: getPublicKeyHex(sk), createdAt: 101, version: 2 }),
  sk,
);
const QDAY = 1_000_000;
const TIP = 950_000;
const anchored = (h: number): (() => OtsVerification) => () => ({ status: 'anchored', blockHeight: h, blockTime: 1_800_000_000 });
const policy = { qDayHeight: QDAY, tipHeight: TIP };

describe('NIP-03 helpers', () => {
  it('v1 digest is the event id; v2 is sha256(id || sig)', () => {
    expect(bytesToHex(otsDigest(commitment))).toBe(commitment.id);
    expect(bytesToHex(otsDigest(commitment, { version: 2 }))).not.toBe(commitment.id);
    expect(() => otsDigest({ id: 'zz' })).toThrow();
    expect(() => otsDigest({ id: commitment.id }, { version: 2 })).toThrow();
    expect(() => otsDigest(commitment, { version: 3 as any })).toThrow();
  });
  it('parses proof header', () => {
    expect(bytesToHex(parseOtsProofHeader(proof).digest)).toBe(commitment.id);
  });
  it('rejects bad proof headers', () => {
    const bad = proof.slice();
    bad[1] ^= 1;
    expect(() => parseOtsProofHeader(bad)).toThrow(/magic/);
    const v = proof.slice();
    v[31] = 2;
    expect(() => parseOtsProofHeader(v)).toThrow(/version/);
    const op = proof.slice();
    op[32] = 0x02;
    expect(() => parseOtsProofHeader(op)).toThrow(/sha256/);
    expect(() => parseOtsProofHeader(proof.slice(0, 40))).toThrow(/short/);
    expect(() => parseOtsProofHeader(new Uint8Array(MAX_OTS_PROOF_BYTES + 1))).toThrow(/large/);
  });
  it('builds kind 1040 attestations per NIP-03, with a v tag for version 2', () => {
    expect(attestation.kind).toBe(KIND_OTS_ATTESTATION);
    expect(attestation.tags).toEqual([['e', commitment.id, 'wss://r.example'], ['k', '1340']]);
    expect(attestationV2.tags).toEqual([['e', commitment.id], ['k', '1340'], ['v', '2']]);
    expect(() =>
      buildOtsAttestation({ target: { id: 'ab'.repeat(32), kind: 1340 }, otsProof: proof, pubkey: commitment.pubkey }),
    ).toThrow(/does not match/);
    expect(() => buildOtsAttestation({ target: commitment, otsProof: proof, pubkey: commitment.pubkey, version: 2 })).toThrow(
      /does not match/,
    );
  });
  it('parses attestation and checks digest vs e tag', () => {
    const r = parseOtsAttestation(attestation);
    expect(r.ok && r.value.targetId).toBe(commitment.id);
    expect(r.ok && r.value.version).toBe(1);
    expect(parseOtsAttestation({ ...attestation, tags: [['e', 'ab'.repeat(32)]] }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, content: '!!' }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, kind: 1 }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, tags: [...attestation.tags, ['k', '1']] }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, tags: [['e', commitment.id], ['k', 'x']] }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, tags: [...attestation.tags, ['v', '3']] }).ok).toBe(false);
    expect(parseOtsAttestation(null).ok).toBe(false);
  });
  it('an attestation with a garbage sig and id is still parsed: its signature is outside the trust path', () => {
    const r = parseOtsAttestation({ ...attestation, sig: 'ff'.repeat(64), id: '00'.repeat(32) });
    expect(r.ok).toBe(true);
  });
});

describe('verifyCommitmentTimestamp (height based)', () => {
  it('accepts an anchored pre-Q-Day commitment and passes the digest to the verifier', async () => {
    const verifier = vi.fn(anchored(900_000));
    const r = await verifyCommitmentTimestamp({ commitment, attestation, verifier, ...policy });
    expect(r).toEqual({
      ok: true,
      value: { eventId: commitment.id, blockHeight: 900_000, blockTime: 1_800_000_000, depth: TIP - 900_000 + 1 },
    });
    expect(bytesToHex((verifier.mock.calls[0] as unknown as [{ digest: Uint8Array }])[0].digest)).toBe(commitment.id);
  });
  it('qDayHeight boundary: equal is rejected, one less is accepted', async () => {
    const p = { qDayHeight: 500, tipHeight: 1000 };
    const eq = await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(500), ...p });
    expect(eq.ok === false && eq.status).toBe('after-q-day');
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(499), ...p })).ok).toBe(true);
  });
  it('depth below minDepth is rejected; exactly minDepth is accepted', async () => {
    const shallow = await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(TIP - 4), ...policy });
    expect(shallow.ok === false && shallow.status).toBe('shallow');
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(TIP - 5), ...policy })).ok).toBe(true);
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(TIP), ...policy, minDepth: 1 })).ok).toBe(true);
  });
  it('blockTime is display only: a late blockTime with an early height still passes', async () => {
    const v = () => ({ status: 'anchored' as const, blockHeight: 10, blockTime: 9_999_999_999 });
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: v, ...policy })).ok).toBe(true);
  });
  it('unchecked and verifier errors are reported as unknown, never as no timestamp', async () => {
    for (const verifier of [() => ({ status: 'unchecked' as const }), () => { throw new Error('offline'); }]) {
      const r = await verifyCommitmentTimestamp({ commitment, attestation, verifier, ...policy });
      expect(r.ok === false && r.status).toBe('unknown');
    }
  });
  it('pending and invalid pass through with their own status', async () => {
    const p = await verifyCommitmentTimestamp({ commitment, attestation, verifier: () => ({ status: 'pending' }), ...policy });
    expect(p.ok === false && p.status).toBe('pending');
    const i = await verifyCommitmentTimestamp({ commitment, attestation, verifier: () => ({ status: 'invalid' }), ...policy });
    expect(i.ok === false && i.status).toBe('invalid');
  });
  it('rejects malformed verifier results and anchors above the tip', async () => {
    const bad = await verifyCommitmentTimestamp({ commitment, attestation, verifier: () => ({ status: 'anchored', blockHeight: 1.5, blockTime: 1 }) as any, ...policy });
    expect(bad.ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: anchored(TIP + 1), ...policy })).ok).toBe(false);
  });
  it('v2: the v2 digest matches, and a v1 digest is rejected when the v tag is 2', async () => {
    expect((await verifyCommitmentTimestamp({ commitment, attestation: attestationV2, verifier: anchored(900_000), ...policy })).ok).toBe(true);
    const mixed = signEvent({ ...attestation, tags: [['e', commitment.id], ['k', '1340'], ['v', '2']] }, sk);
    const r = await verifyCommitmentTimestamp({ commitment, attestation: mixed, verifier: anchored(900_000), ...policy });
    expect(r).toEqual({ ok: false, status: 'invalid', reason: 'proof digest does not match target' });
  });
  it('rejects another event, an invalid commitment and invalid policy', async () => {
    const other = createCommitment({ nostrSecretKey: nsec(21), shadowSecretKey: shadow.secretKey, createdAt: 5 });
    const v = anchored(1);
    expect((await verifyCommitmentTimestamp({ commitment: other, attestation, verifier: v, ...policy })).ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment: { ...commitment, sig: '00'.repeat(64) }, attestation, verifier: v, ...policy })).ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: v, qDayHeight: NaN, tipHeight: TIP })).ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: v, qDayHeight: QDAY, tipHeight: undefined as any })).ok).toBe(false);
  });
});
