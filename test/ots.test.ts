import { describe, it, expect, vi } from 'vitest';
import {
  KIND_OTS_ATTESTATION,
  MAX_OTS_PROOF_BYTES,
  buildOtsAttestation,
  bytesToHex,
  createCommitment,
  generateShadowKey,
  getPublicKeyHex,
  otsDigest,
  parseOtsAttestation,
  parseOtsProofHeader,
  signEvent,
  verifyCommitmentTimestamp,
} from '../src/index.js';
import { fakeOtsProof, nsec, seed48 } from './helpers.js';

const sk = nsec(20);
const shadow = generateShadowKey(seed48(20));
const commitment = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, createdAt: 100 });
const proof = fakeOtsProof(commitment.id);
const attestation = signEvent(
  buildOtsAttestation({ target: commitment, otsProof: proof, pubkey: getPublicKeyHex(sk), createdAt: 101, relayHint: 'wss://r.example' }),
  sk,
);
const QDAY = 2_000_000_000;

describe('NIP-03 helpers', () => {
  it('digest is the event id', () => {
    expect(bytesToHex(otsDigest(commitment))).toBe(commitment.id);
    expect(() => otsDigest({ id: 'zz' })).toThrow();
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
  it('builds a kind 1040 attestation per NIP-03', () => {
    expect(attestation.kind).toBe(KIND_OTS_ATTESTATION);
    expect(attestation.tags).toEqual([['e', commitment.id, 'wss://r.example'], ['k', '1340']]);
    expect(() => buildOtsAttestation({ target: { id: 'ab'.repeat(32), kind: 1340 }, otsProof: proof, pubkey: commitment.pubkey })).toThrow(/does not match/);
  });
  it('parses attestation and checks digest vs e tag', () => {
    const r = parseOtsAttestation(attestation);
    expect(r.ok && r.value.targetId).toBe(commitment.id);
    expect(parseOtsAttestation({ ...attestation, tags: [['e', 'ab'.repeat(32)]] }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, content: '!!' }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, kind: 1 }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, tags: [...attestation.tags, ['k', '1']] }).ok).toBe(false);
    expect(parseOtsAttestation({ ...attestation, tags: [['e', commitment.id], ['k', 'x']] }).ok).toBe(false);
    expect(parseOtsAttestation(null).ok).toBe(false);
  });
});

describe('verifyCommitmentTimestamp', () => {
  it('accepts an anchored pre-Q-Day commitment', async () => {
    const verifier = vi.fn(() => ({ blockHeight: 900_000, blockTime: 1_800_000_000 }));
    const r = await verifyCommitmentTimestamp({ commitment, attestation, verifier, qDay: QDAY });
    expect(r).toEqual({ ok: true, value: { blockHeight: 900_000, blockTime: 1_800_000_000, commitmentId: commitment.id } });
    expect(bytesToHex(verifier.mock.calls[0][0].digest)).toBe(commitment.id);
  });
  it('rejects anchoring at or after Q-Day', async () => {
    const r = await verifyCommitmentTimestamp({ commitment, attestation, verifier: async () => ({ blockHeight: 1, blockTime: QDAY }), qDay: QDAY });
    expect(r.ok).toBe(false);
  });
  it('rejects pending, throwing or malformed verifier results', async () => {
    for (const verifier of [() => null, () => { throw new Error('x'); }, () => ({ blockHeight: 1.5, blockTime: 1 }) as any]) {
      expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier, qDay: QDAY })).ok).toBe(false);
    }
  });
  it('rejects an attestation for another event and an invalid commitment', async () => {
    const other = createCommitment({ nostrSecretKey: nsec(21), shadowSecretKey: shadow.secretKey, createdAt: 5 });
    const v = () => ({ blockHeight: 1, blockTime: 1 });
    expect((await verifyCommitmentTimestamp({ commitment: other, attestation, verifier: v, qDay: QDAY })).ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment: { ...commitment, sig: '00'.repeat(64) }, attestation, verifier: v, qDay: QDAY })).ok).toBe(false);
    expect((await verifyCommitmentTimestamp({ commitment, attestation, verifier: v, qDay: NaN })).ok).toBe(false);
  });
});
