/**
 * Standing resolution: which commitment, if any, speaks for an npub after Q-Day.
 *
 * Rules (see SPEC.md):
 * - Only commitments anchored strictly before `qDayHeight`, at `minDepth` or deeper, count.
 * - The earliest anchor height wins. Commitments to the same shadow key are one candidate
 *   at their earliest height.
 * - Two distinct shadow keys at the winning height: `tied`, no winner.
 * - A competitor with a Bitcoin attestation that could not be checked, for another
 *   shadow key, at an unknown height or at or below the winner: `conflicts-unknown`.
 *   A proof with no recognised Bitcoin attestation is pending, not unknown.
 * - A shadow key revoked by an anchored pre-Q-Day revocation loses standing.
 * - `created_at` is never used.
 */
import { verifyCommitment } from './commitment.js';
import { isEventShape } from './event.js';
import { verifyRevocationAgainst, KIND_SHADOW_REVOCATION } from './revocation.js';
import { MAX_CANDIDATES } from './rotation.js';
import { verifyEventTimestamp, type TimestampPolicy } from './ots.js';
import type { NostrEvent, ShadowCommitment } from './types.js';

export type StandingResult =
  | { status: 'standing'; commitment: ShadowCommitment; blockHeight: number }
  | { status: 'tied' }
  | { status: 'conflicts-unknown' }
  | { status: 'none' }
  | { status: 'revoked' };

export interface StandingParams extends TimestampPolicy {
  /** Nostr pubkey (hex) whose standing is being resolved. */
  pubkey: string;
  /** Candidate commitments, each with the kind 1040 attestation for it. */
  candidates: { commitment: unknown; attestation: unknown }[];
  /** Candidate revocations (kind 1342), each with its own attestation. */
  revocations?: { revocation: unknown; attestation: unknown }[];
}

/**
 * Resolve standing for `pubkey`. Throws if `qDayHeight` or `tipHeight` is missing or
 * invalid: without an agreed Q-Day height nothing can have standing. The result does
 * not depend on input order.
 */
export async function resolveStanding(params: StandingParams): Promise<StandingResult> {
  if (!Number.isSafeInteger(params.qDayHeight) || params.qDayHeight <= 0) {
    throw new TypeError('resolveStanding: qDayHeight is required');
  }
  if (!Number.isSafeInteger(params.tipHeight) || params.tipHeight < 0) {
    throw new TypeError('resolveStanding: tipHeight is required');
  }
  const candidates = params.candidates;
  const revocations = params.revocations ?? [];
  if (!Array.isArray(candidates) || !Array.isArray(revocations)) throw new TypeError('resolveStanding: invalid input');
  if (candidates.length > MAX_CANDIDATES || revocations.length > MAX_CANDIDATES) return { status: 'conflicts-unknown' };

  // Earliest anchored height per shadow key, plus the commitments seen for each key.
  const anchored = new Map<string, { height: number; commitment: ShadowCommitment }>();
  const commitmentsById = new Map<string, ShadowCommitment>();
  // Unchecked candidates: shadow key and claimed height (-1 when unknown, so it always conflicts).
  const unknownCandidates: { shadowPubkey: string; height: number }[] = [];

  for (const cand of candidates) {
    const c = verifyCommitment(cand?.commitment);
    if (!c.ok || c.value.pubkey !== params.pubkey) continue;
    commitmentsById.set(c.value.eventId, c.value);
    const ev = cand.commitment as NostrEvent;
    const t = await verifyEventTimestamp({ id: ev.id, sig: ev.sig, kind: ev.kind }, cand.attestation, params);
    if (t.ok) {
      const prev = anchored.get(c.value.shadowPubkey);
      if (
        !prev ||
        t.value.blockHeight < prev.height ||
        (t.value.blockHeight === prev.height && c.value.eventId < prev.commitment.eventId)
      ) {
        anchored.set(c.value.shadowPubkey, { height: t.value.blockHeight, commitment: c.value });
      }
    } else if (t.status === 'unknown') {
      unknownCandidates.push({ shadowPubkey: c.value.shadowPubkey, height: t.claimedHeight ?? -1 });
    }
    // pending, shallow, after-q-day and invalid candidates cannot precede a deep anchor.
  }

  // Revoked shadow keys (anchored pre-Q-Day revocations only).
  const revoked = new Set<string>();
  let unknownRevocation = false;
  for (const rv of revocations) {
    const r = rv?.revocation as NostrEvent | undefined;
    if (!isEventShape(r) || r.kind !== KIND_SHADOW_REVOCATION) continue;
    const target = commitmentsById.get(r.tags.find((t) => t[0] === 'e')?.[1] ?? '');
    if (!target) continue;
    const v = verifyRevocationAgainst(r, target);
    if (!v.ok) continue;
    const t = await verifyEventTimestamp({ id: r.id, sig: r.sig, kind: r.kind }, rv.attestation, params);
    if (t.ok) revoked.add(v.value.shadowPubkey);
    else if (t.status === 'unknown') unknownRevocation = true;
  }

  const live = [...anchored.entries()].filter(([k]) => !revoked.has(k));
  if (live.length === 0) {
    if (unknownCandidates.length > 0 || unknownRevocation) return { status: 'conflicts-unknown' };
    return anchored.size > 0 ? { status: 'revoked' } : { status: 'none' };
  }
  if (unknownRevocation) return { status: 'conflicts-unknown' };
  const minHeight = Math.min(...live.map(([, v]) => v.height));
  const winners = live.filter(([, v]) => v.height === minHeight);
  // An unchecked competitor for another shadow key could sit at or below the winner.
  const winnerKey = winners[0][0];
  if (unknownCandidates.some((u) => u.height <= minHeight && (winners.length > 1 || u.shadowPubkey !== winnerKey))) {
    return { status: 'conflicts-unknown' };
  }
  if (winners.length > 1) return { status: 'tied' };
  return { status: 'standing', commitment: winners[0][1].commitment, blockHeight: minHeight };
}
