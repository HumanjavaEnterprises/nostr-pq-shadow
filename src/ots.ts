/**
 * NIP-03 OpenTimestamps helpers for shadow commitments.
 *
 * This module does not make network calls and does not verify Bitcoin block headers
 * itself. Full OTS proof verification is delegated to a caller-supplied
 * `OtsProofVerifier`, which typically wraps an OTS implementation and a trusted
 * source of Bitcoin headers.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from './encoding.js';
import { getSingleTag, isEventShape, nowSeconds } from './event.js';
import { KIND_SHADOW_COMMITMENT, verifyCommitment } from './commitment.js';
import type { NostrEvent, UnsignedEvent, VerifyResult } from './types.js';

/** NIP-03 OpenTimestamps attestation kind. */
export const KIND_OTS_ATTESTATION = 1040;

/** Magic header of a detached OpenTimestamps proof file. */
export const OTS_HEADER_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50,
  0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);
const OTS_MAJOR_VERSION = 0x01;
const OTS_OP_SHA256 = 0x08;

/** Upper bound on accepted OTS proof size (bytes). Real proofs are a few KB at most. */
export const MAX_OTS_PROOF_BYTES = 32 * 1024;

/**
 * The 32-byte digest to timestamp for an event: per NIP-03, the event id.
 * Feed this to an OpenTimestamps client (e.g. `ots stamp` on a file whose sha256 is this value,
 * or a digest-mode stamp call).
 */
export function otsDigest(event: { id: string }): Uint8Array {
  return hexToBytes(event.id, 32, 'event id');
}

export interface ParsedOtsProof {
  /** The sha256 digest the proof commits to. */
  digest: Uint8Array;
  /** Full proof bytes, for passing to a verifier. */
  proof: Uint8Array;
}

/**
 * Parse the header of a detached OTS proof and extract its sha256 digest.
 * Only sha256 file-hash proofs are accepted. The timestamp tree itself is not interpreted.
 */
export function parseOtsProofHeader(proof: Uint8Array): ParsedOtsProof {
  if (!(proof instanceof Uint8Array)) throw new TypeError('ots proof: expected Uint8Array');
  if (proof.length > MAX_OTS_PROOF_BYTES) throw new Error('ots proof: too large');
  const m = OTS_HEADER_MAGIC.length;
  if (proof.length < m + 2 + 32) throw new Error('ots proof: too short');
  for (let i = 0; i < m; i++) if (proof[i] !== OTS_HEADER_MAGIC[i]) throw new Error('ots proof: bad magic');
  if (proof[m] !== OTS_MAJOR_VERSION) throw new Error('ots proof: unsupported version');
  if (proof[m + 1] !== OTS_OP_SHA256) throw new Error('ots proof: only sha256 file hash supported');
  return { digest: proof.slice(m + 2, m + 2 + 32), proof };
}

/** Build an unsigned NIP-03 kind 1040 attestation event for a commitment. */
export function buildOtsAttestation(params: {
  /** Event being attested (normally a kind 1340 commitment). */
  target: { id: string; kind: number };
  /** Detached OTS proof bytes whose digest is the target event id. */
  otsProof: Uint8Array;
  /** Pubkey of the attestation author (any key may publish an attestation). */
  pubkey: string;
  relayHint?: string;
  createdAt?: number;
}): UnsignedEvent {
  const { digest } = parseOtsProofHeader(params.otsProof);
  if (bytesToHex(digest) !== params.target.id) throw new Error('ots proof digest does not match target id');
  hexToBytes(params.pubkey, 32, 'pubkey');
  const e = params.relayHint ? ['e', params.target.id, params.relayHint] : ['e', params.target.id];
  return {
    pubkey: params.pubkey,
    created_at: params.createdAt ?? nowSeconds(),
    kind: KIND_OTS_ATTESTATION,
    tags: [e, ['k', String(params.target.kind)]],
    content: bytesToBase64(params.otsProof),
  };
}

export interface ParsedOtsAttestation {
  targetId: string;
  targetKind: number | undefined;
  digest: Uint8Array;
  proof: Uint8Array;
}

/**
 * Parse a kind 1040 attestation. Checks structure and that the proof digest equals
 * the referenced event id. The attestation's own Schnorr signature is not required
 * for validity: the OTS proof is self-authenticating against Bitcoin.
 */
export function parseOtsAttestation(event: unknown): VerifyResult<ParsedOtsAttestation> {
  try {
    if (!isEventShape(event)) return { ok: false, reason: 'not an event' };
    const e = event as NostrEvent;
    if (e.kind !== KIND_OTS_ATTESTATION) return { ok: false, reason: 'wrong kind' };
    const [, targetId] = getSingleTag(e, 'e');
    hexToBytes(targetId, 32, 'e tag');
    const kTags = e.tags.filter((t) => t[0] === 'k');
    if (kTags.length > 1) return { ok: false, reason: 'multiple k tags' };
    let targetKind: number | undefined;
    if (kTags.length === 1) {
      if (!/^\d{1,10}$/.test(kTags[0][1] ?? '')) return { ok: false, reason: 'bad k tag' };
      targetKind = Number(kTags[0][1]);
    }
    if (e.content.length > Math.ceil(MAX_OTS_PROOF_BYTES / 3) * 4) return { ok: false, reason: 'proof too large' };
    const proof = base64ToBytes(e.content, 'ots content');
    const { digest } = parseOtsProofHeader(proof);
    if (bytesToHex(digest) !== targetId) return { ok: false, reason: 'proof digest does not match e tag' };
    return { ok: true, value: { targetId, targetKind, digest, proof } };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed attestation' };
  }
}

/** Result a verifier returns when a proof is complete and anchored in Bitcoin. */
export interface OtsBitcoinAttestation {
  /** Height of the Bitcoin block the proof commits into. */
  blockHeight: number;
  /** Block header time (unix seconds) of that block. */
  blockTime: number;
}

/**
 * Caller-supplied OTS verifier. It must fully verify the proof's operations from
 * `digest` to a Bitcoin block merkle root using headers the caller trusts, and
 * return the earliest anchoring block, or null if the proof is pending/invalid.
 */
export type OtsProofVerifier = (input: {
  digest: Uint8Array;
  proof: Uint8Array;
}) => Promise<OtsBitcoinAttestation | null> | OtsBitcoinAttestation | null;

/**
 * Establish that a commitment existed before `qDay` (unix seconds): verifies the
 * commitment, parses the attestation, checks it targets the commitment, delegates
 * proof verification, and requires the anchoring block time to be strictly before Q-Day.
 */
export async function verifyCommitmentTimestamp(params: {
  commitment: unknown;
  attestation: unknown;
  verifier: OtsProofVerifier;
  qDay: number;
}): Promise<VerifyResult<OtsBitcoinAttestation & { commitmentId: string }>> {
  const c = verifyCommitment(params.commitment);
  if (!c.ok) return { ok: false, reason: `commitment: ${c.reason}` };
  const a = parseOtsAttestation(params.attestation);
  if (!a.ok) return { ok: false, reason: `attestation: ${a.reason}` };
  if (a.value.targetId !== c.value.eventId) return { ok: false, reason: 'attestation targets another event' };
  if (a.value.targetKind !== undefined && a.value.targetKind !== KIND_SHADOW_COMMITMENT) {
    return { ok: false, reason: 'attestation k tag mismatch' };
  }
  if (!Number.isSafeInteger(params.qDay)) return { ok: false, reason: 'invalid qDay' };
  let res: OtsBitcoinAttestation | null;
  try {
    res = await params.verifier({ digest: a.value.digest, proof: a.value.proof });
  } catch (err) {
    return { ok: false, reason: `verifier error: ${err instanceof Error ? err.message : 'unknown'}` };
  }
  if (!res) return { ok: false, reason: 'proof not anchored in Bitcoin' };
  if (!Number.isSafeInteger(res.blockTime) || !Number.isSafeInteger(res.blockHeight)) {
    return { ok: false, reason: 'verifier returned malformed result' };
  }
  if (res.blockTime >= params.qDay) return { ok: false, reason: 'commitment not anchored before Q-Day' };
  return { ok: true, value: { ...res, commitmentId: c.value.eventId } };
}
