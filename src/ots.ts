/**
 * NIP-03 OpenTimestamps helpers for shadow events.
 *
 * This module does not make network calls and does not verify Bitcoin block headers
 * itself. Full OTS proof verification is delegated to a caller-supplied
 * `OtsProofVerifier`, which typically wraps an OTS implementation and a trusted
 * source of Bitcoin headers.
 *
 * The kind 1040 event's own Schnorr signature is never checked and never trusted.
 * Its validity comes only from the OTS proof.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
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

/** Default number of confirmations required (anchor block counts as 1). */
export const DEFAULT_MIN_DEPTH = 6;

/** NIP-03 digest version. 1: the event id. 2: `sha256(id_bytes || sig_bytes)`. */
export type OtsDigestVersion = 1 | 2;

/**
 * The 32-byte digest to timestamp for an event. Version 1 (default) is the event id.
 * Version 2 is `sha256(id_bytes || sig_bytes)`, which also commits to the signature.
 */
export function otsDigest(event: { id: string; sig?: string }, opts: { version?: OtsDigestVersion } = {}): Uint8Array {
  const version = opts.version ?? 1;
  const id = hexToBytes(event.id, 32, 'event id');
  if (version === 1) return id;
  if (version === 2) return sha256(concatBytes(id, hexToBytes(event.sig, 64, 'event sig')));
  throw new Error('unsupported digest version');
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

/** Build an unsigned NIP-03 kind 1040 attestation event. */
export function buildOtsAttestation(params: {
  /** Event being attested (normally a kind 1340 commitment). `sig` is needed for version 2. */
  target: { id: string; kind: number; sig?: string };
  /** Detached OTS proof bytes whose digest is `otsDigest(target, { version })`. */
  otsProof: Uint8Array;
  /** Pubkey of the attestation author (any key may publish an attestation). */
  pubkey: string;
  relayHint?: string;
  createdAt?: number;
  /** Digest version. Default 1; version 2 adds a `["v", "2"]` tag. */
  version?: OtsDigestVersion;
}): UnsignedEvent {
  const version = params.version ?? 1;
  const { digest } = parseOtsProofHeader(params.otsProof);
  if (bytesToHex(digest) !== bytesToHex(otsDigest(params.target, { version }))) {
    throw new Error('ots proof digest does not match target');
  }
  hexToBytes(params.pubkey, 32, 'pubkey');
  const e = params.relayHint ? ['e', params.target.id, params.relayHint] : ['e', params.target.id];
  const tags = [e, ['k', String(params.target.kind)]];
  if (version === 2) tags.push(['v', '2']);
  return {
    pubkey: params.pubkey,
    created_at: params.createdAt ?? nowSeconds(),
    kind: KIND_OTS_ATTESTATION,
    tags,
    content: bytesToBase64(params.otsProof),
  };
}

export interface ParsedOtsAttestation {
  targetId: string;
  targetKind: number | undefined;
  /** Digest version from the `v` tag (absent means 1). */
  version: OtsDigestVersion;
  digest: Uint8Array;
  proof: Uint8Array;
}

/**
 * Parse a kind 1040 attestation. Checks structure, and for version 1 that the proof
 * digest equals the referenced event id. A version 2 digest needs the target's
 * signature and is checked by `verifyCommitmentTimestamp`. The attestation's own
 * id and Schnorr signature are not checked: they are outside the trust path.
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
    const vTags = e.tags.filter((t) => t[0] === 'v');
    if (vTags.length > 1) return { ok: false, reason: 'multiple v tags' };
    let version: OtsDigestVersion = 1;
    if (vTags.length === 1) {
      if (vTags[0][1] === '2') version = 2;
      else return { ok: false, reason: 'unsupported v tag' };
    }
    if (e.content.length > Math.ceil(MAX_OTS_PROOF_BYTES / 3) * 4) return { ok: false, reason: 'proof too large' };
    const proof = base64ToBytes(e.content, 'ots content');
    const { digest } = parseOtsProofHeader(proof);
    if (version === 1 && bytesToHex(digest) !== targetId) {
      return { ok: false, reason: 'proof digest does not match e tag' };
    }
    return { ok: true, value: { targetId, targetKind, version, digest, proof } };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed attestation' };
  }
}

/** What a caller-supplied verifier reports for a proof. */
export type OtsVerification =
  /** Fully verified to a Bitcoin block the caller trusts. `blockTime` is display only. */
  | { status: 'anchored'; blockHeight: number; blockTime: number }
  /**
   * No recognised Bitcoin attestation: only calendar (pending) or unknown-notary
   * attestations. The proof cannot anchor anything yet.
   */
  | { status: 'pending' }
  /**
   * The proof carries a Bitcoin attestation the verifier could not check right now
   * (no header for that height, offline). `blockHeight`, when given, is the least
   * height named by such an attestation; it lets callers ignore an unchecked
   * competitor that could only be later. Never use `unchecked` for a proof with no
   * Bitcoin attestation: that is `pending`.
   */
  | { status: 'unchecked'; blockHeight?: number }
  /** The proof is malformed or does not lead to a trusted block. */
  | { status: 'invalid' };

/**
 * Caller-supplied OTS verifier. It must fully verify the proof's operations from
 * `digest` to a Bitcoin block merkle root using headers the caller trusts, and report
 * the earliest anchoring block. See SPEC.md for the walker bounds and header trust a
 * verifier is expected to apply.
 */
export type OtsProofVerifier = (input: { digest: Uint8Array; proof: Uint8Array }) =>
  | Promise<OtsVerification>
  | OtsVerification;

/** Parameters shared by the timestamp checks. */
export interface TimestampPolicy {
  verifier: OtsProofVerifier;
  /** Agreed Q-Day as a Bitcoin block height. Anchors must be strictly below it. Required. */
  qDayHeight: number;
  /** Current best block height as known to the caller. */
  tipHeight: number;
  /** Confirmations required, counting the anchor block. Default 6. */
  minDepth?: number;
}

export interface AnchoredTimestamp {
  eventId: string;
  blockHeight: number;
  /** Display only; never used for ordering or Q-Day decisions. */
  blockTime: number;
  depth: number;
}

/**
 * Outcome of a timestamp check. `unknown` means the proof could not be checked: callers
 * must treat it as "unknown", never as "no timestamp".
 */
export type TimestampResult =
  | { ok: true; value: AnchoredTimestamp }
  | {
      ok: false;
      status: 'invalid' | 'pending' | 'unknown' | 'shallow' | 'after-q-day';
      reason: string;
      /** For `unknown` only: least block height the unchecked proof claims, when known. */
      claimedHeight?: number;
    };

/** @internal Timestamp check for an already verified event. */
export async function verifyEventTimestamp(
  target: { id: string; sig: string; kind: number },
  attestation: unknown,
  policy: TimestampPolicy,
): Promise<TimestampResult> {
  const minDepth = policy.minDepth ?? DEFAULT_MIN_DEPTH;
  if (!Number.isSafeInteger(policy.qDayHeight) || policy.qDayHeight <= 0) {
    return { ok: false, status: 'invalid', reason: 'invalid qDayHeight' };
  }
  if (!Number.isSafeInteger(policy.tipHeight) || policy.tipHeight < 0) {
    return { ok: false, status: 'invalid', reason: 'invalid tipHeight' };
  }
  if (!Number.isSafeInteger(minDepth) || minDepth < 1) return { ok: false, status: 'invalid', reason: 'invalid minDepth' };
  const a = parseOtsAttestation(attestation);
  if (!a.ok) return { ok: false, status: 'invalid', reason: `attestation: ${a.reason}` };
  if (a.value.targetId !== target.id) return { ok: false, status: 'invalid', reason: 'attestation targets another event' };
  if (a.value.targetKind !== undefined && a.value.targetKind !== target.kind) {
    return { ok: false, status: 'invalid', reason: 'attestation k tag mismatch' };
  }
  let expected: Uint8Array;
  try {
    expected = otsDigest(target, { version: a.value.version });
  } catch {
    return { ok: false, status: 'invalid', reason: 'cannot compute digest' };
  }
  if (bytesToHex(expected) !== bytesToHex(a.value.digest)) {
    return { ok: false, status: 'invalid', reason: 'proof digest does not match target' };
  }
  let res: OtsVerification;
  try {
    res = await policy.verifier({ digest: a.value.digest, proof: a.value.proof });
  } catch (err) {
    return { ok: false, status: 'unknown', reason: `verifier error: ${err instanceof Error ? err.message : 'unknown'}` };
  }
  if (!res || typeof res !== 'object') return { ok: false, status: 'unknown', reason: 'verifier returned malformed result' };
  if (res.status === 'unchecked') {
    const h = res.blockHeight;
    if (h === undefined || !Number.isSafeInteger(h) || h < 0) return { ok: false, status: 'unknown', reason: 'proof unchecked' };
    // Even if the unchecked attestation is genuine it is at or after Q-Day, so it cannot count.
    if (h >= policy.qDayHeight) return { ok: false, status: 'after-q-day', reason: 'not anchored before Q-Day' };
    return { ok: false, status: 'unknown', reason: 'proof unchecked', claimedHeight: h };
  }
  if (res.status === 'pending') return { ok: false, status: 'pending', reason: 'proof not yet anchored' };
  if (res.status !== 'anchored') return { ok: false, status: 'invalid', reason: 'proof invalid' };
  if (!Number.isSafeInteger(res.blockHeight) || res.blockHeight < 0 || !Number.isSafeInteger(res.blockTime)) {
    return { ok: false, status: 'unknown', reason: 'verifier returned malformed result' };
  }
  if (res.blockHeight > policy.tipHeight) return { ok: false, status: 'invalid', reason: 'anchor above tip height' };
  if (res.blockHeight >= policy.qDayHeight) {
    return { ok: false, status: 'after-q-day', reason: 'not anchored before Q-Day' };
  }
  const depth = policy.tipHeight - res.blockHeight + 1;
  if (depth < minDepth) return { ok: false, status: 'shallow', reason: 'anchor below minimum depth' };
  return { ok: true, value: { eventId: target.id, blockHeight: res.blockHeight, blockTime: res.blockTime, depth } };
}

/**
 * Establish that a commitment was anchored in Bitcoin strictly before `qDayHeight`
 * with at least `minDepth` confirmations: verifies the commitment, parses the
 * attestation, checks the digest (v1 or v2), and delegates proof verification.
 */
export async function verifyCommitmentTimestamp(
  params: { commitment: unknown; attestation: unknown } & TimestampPolicy,
): Promise<TimestampResult> {
  const c = verifyCommitment(params.commitment);
  if (!c.ok) return { ok: false, status: 'invalid', reason: `commitment: ${c.reason}` };
  const e = params.commitment as NostrEvent;
  return verifyEventTimestamp({ id: e.id, sig: e.sig, kind: KIND_SHADOW_COMMITMENT }, params.attestation, params);
}
