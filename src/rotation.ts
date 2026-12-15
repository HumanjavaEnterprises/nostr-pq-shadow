/**
 * Post-Q-Day key rotation authorised by the shadow key.
 *
 * The rotation event is published and Schnorr-signed by the NEW key (proving the new
 * key is held). Authority comes from the shadow signature, which binds old pubkey,
 * new pubkey, shadow pubkey, the commitment id, the previous rotation id and
 * created_at. The old key's signature is deliberately not required: after Q-Day it
 * proves nothing.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from './encoding.js';
import {
  MAX_EVENT_BYTES,
  eventByteLength,
  getPublicKeyHex,
  getSingleTag,
  isEventShape,
  nowSeconds,
  signEvent,
  verifyEventSignature,
} from './event.js';
import { verifyCommitment } from './commitment.js';
import {
  ZERO_ID,
  rotationMessage,
  shadowPublicKeyFromSecret,
  shadowSign,
  verifyShadowSignature,
} from './shadow.js';
import { DEFAULT_MIN_DEPTH, verifyEventTimestamp, type TimestampPolicy } from './ots.js';
import type { NostrEvent, ShadowCommitment, ShadowRotation, VerifyResult } from './types.js';

/** Provisional, draft event kind for shadow-authorised rotations. Subject to change. */
export const KIND_SHADOW_ROTATION = 1341;

/** Upper bound on candidate sets handled by the resolution helpers. */
export const MAX_CANDIDATES = 256;

export interface CreateRotationOptions {
  /** The commitment event that bound the old key to the shadow key. */
  commitment: NostrEvent;
  /** 64-byte shadow secret key. Not retained or modified. */
  shadowSecretKey: Uint8Array;
  /** 32-byte secret key of the NEW Nostr identity. Not retained or modified. */
  newNostrSecretKey: Uint8Array;
  /** Id of the previous rotation in the chain. Omit for the first rotation. */
  prev?: string;
  createdAt?: number;
  content?: string;
}

/** Create a shadow-authorised rotation from the committed (old) key to a new key. */
export function createRotation(opts: CreateRotationOptions): NostrEvent {
  const c = verifyCommitment(opts.commitment);
  if (!c.ok) throw new Error(`createRotation: commitment invalid (${c.reason})`);
  const shadowPubHex = bytesToHex(shadowPublicKeyFromSecret(opts.shadowSecretKey));
  if (shadowPubHex !== c.value.shadowPubkey) {
    throw new Error('createRotation: shadow key does not match commitment');
  }
  const newPubkey = getPublicKeyHex(opts.newNostrSecretKey);
  if (newPubkey === c.value.pubkey) throw new Error('createRotation: new key equals old key');
  const prev = opts.prev ?? ZERO_ID;
  hexToBytes(prev, 32, 'prev');
  const createdAt = opts.createdAt ?? nowSeconds();
  const msg = rotationMessage(c.value.pubkey, newPubkey, shadowPubHex, c.value.eventId, prev, createdAt);
  const sig = shadowSign('rotate', msg, opts.shadowSecretKey, c.value.algorithm);
  const signed = signEvent(
    {
      pubkey: newPubkey,
      created_at: createdAt,
      kind: KIND_SHADOW_ROTATION,
      tags: [
        ['p', c.value.pubkey],
        ['e', c.value.eventId],
        ['prev', prev],
        ['shadow', shadowPubHex],
        ['shadow-sig', bytesToBase64(sig)],
      ],
      content: opts.content ?? '',
    },
    opts.newNostrSecretKey,
  );
  if (eventByteLength(signed) > MAX_EVENT_BYTES) throw new Error('rotation exceeds MAX_EVENT_BYTES');
  return signed;
}

function verifyRotationAgainst(rotation: unknown, c: ShadowCommitment): VerifyResult<ShadowRotation> {
  try {
    if (!isEventShape(rotation)) return { ok: false, reason: 'invalid event or signature' };
    if (eventByteLength(rotation) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    if (!verifyEventSignature(rotation)) return { ok: false, reason: 'invalid event or signature' };
    const r = rotation as NostrEvent;
    if (r.kind !== KIND_SHADOW_ROTATION) return { ok: false, reason: 'wrong kind' };
    if (eventByteLength(r) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    const [, oldPk] = getSingleTag(r, 'p');
    const [, commitId] = getSingleTag(r, 'e');
    const [, prev] = getSingleTag(r, 'prev');
    const [, shadowPubHex] = getSingleTag(r, 'shadow');
    const [, sigB64] = getSingleTag(r, 'shadow-sig');
    if (oldPk !== c.pubkey) return { ok: false, reason: 'old pubkey does not match commitment' };
    if (commitId !== c.eventId) return { ok: false, reason: 'commitment id mismatch' };
    if (shadowPubHex !== c.shadowPubkey) return { ok: false, reason: 'shadow key mismatch' };
    if (r.pubkey === oldPk) return { ok: false, reason: 'new key equals old key' };
    hexToBytes(prev, 32, 'prev');
    const msg = rotationMessage(oldPk, r.pubkey, shadowPubHex, commitId, prev, r.created_at);
    const sig = base64ToBytes(sigB64, 'shadow-sig');
    if (!verifyShadowSignature('rotate', sig, msg, hexToBytes(shadowPubHex, 32), c.algorithm)) {
      return { ok: false, reason: 'invalid shadow signature' };
    }
    return {
      ok: true,
      value: {
        eventId: r.id,
        oldPubkey: oldPk,
        newPubkey: r.pubkey,
        shadowPubkey: shadowPubHex,
        commitmentId: commitId,
        prev,
        createdAt: r.created_at,
      },
    };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed rotation' };
  }
}

/**
 * Verify one rotation against its commitment. Never throws.
 *
 * Callers MUST separately establish that the commitment predates Q-Day (see
 * `verifyCommitmentTimestamp` and `resolveStanding`); otherwise an attacker who can
 * forge Schnorr signatures could publish a fresh commitment to their own shadow key.
 */
export function verifyRotation(rotation: unknown, commitment: unknown): VerifyResult<ShadowRotation> {
  const c = verifyCommitment(commitment);
  if (!c.ok) return { ok: false, reason: `commitment: ${c.reason}` };
  return verifyRotationAgainst(rotation, c.value);
}

export type RotationResolution =
  | { status: 'none' }
  | { status: 'rotated'; rotation: ShadowRotation }
  | { status: 'equivocation' }
  | { status: 'conflicts-unknown' };

/**
 * Resolve the candidate rotations seen for one commitment and one `prev` (default: the
 * first rotation). Invalid candidates are ignored, identical events are deduplicated.
 * Two valid rotations with the same commitment and `prev` but different new keys are
 * equivocation: neither counts. The result does not depend on input order. More than
 * `MAX_CANDIDATES` inputs yields `conflicts-unknown`.
 */
export function resolveRotations(params: {
  commitment: unknown;
  candidates: unknown[];
  prev?: string;
}): RotationResolution {
  if (!Array.isArray(params.candidates) || params.candidates.length > MAX_CANDIDATES) {
    return { status: 'conflicts-unknown' };
  }
  const c = verifyCommitment(params.commitment);
  if (!c.ok) return { status: 'none' };
  const prev = params.prev ?? ZERO_ID;
  const byId = new Map<string, ShadowRotation>();
  for (const cand of params.candidates) {
    const r = verifyRotationAgainst(cand, c.value);
    if (r.ok && r.value.prev === prev) byId.set(r.value.eventId, r.value);
  }
  if (byId.size === 0) return { status: 'none' };
  const newKeys = new Set([...byId.values()].map((r) => r.newPubkey));
  if (newKeys.size > 1) return { status: 'equivocation' };
  // Same new key published more than once: pick the lowest id so the result is order independent.
  const ids = [...byId.keys()].sort();
  return { status: 'rotated', rotation: byId.get(ids[0])! };
}

export type RotationChainResult =
  | { ok: true; value: { finalPubkey: string; links: ShadowRotation[] } }
  | { ok: false; reason: string };

export interface RotationChainParams extends TimestampPolicy {
  /** Root commitment. Its own standing is the caller's job (see `resolveStanding`). */
  commitment: unknown;
  rotations: unknown[];
  /** Commitments of later keys in the chain, each with its kind 1040 attestation. */
  commitments?: { commitment: unknown; attestation: unknown }[];
  maxDepth?: number;
}

/**
 * Verify a chain of rotations starting at `commitment`. Each later link must be
 * authorised by a commitment of the key it rotates away from, passed in
 * `commitments`, anchored strictly before `qDayHeight` at `minDepth` or deeper under
 * the same policy as `resolveStanding`. Each link's `prev` must equal the id of the
 * link before it, and `created_at` must strictly increase along the chain. Fails
 * closed on any gap, fork, ambiguity, unused rotation or commitment, unanchored or
 * unknown later commitment, or depth over `maxDepth`: the result is invalid, never
 * partial. Never throws.
 *
 * The root commitment's standing is not checked here (see `resolveStanding`).
 */
export async function verifyRotationChain(params: RotationChainParams): Promise<RotationChainResult> {
  if (!params || typeof params !== 'object') return { ok: false, reason: 'invalid input' };
  if (!Number.isSafeInteger(params.qDayHeight) || params.qDayHeight <= 0) return { ok: false, reason: 'invalid qDayHeight' };
  if (!Number.isSafeInteger(params.tipHeight) || params.tipHeight < 0) return { ok: false, reason: 'invalid tipHeight' };
  if (typeof params.verifier !== 'function') return { ok: false, reason: 'invalid verifier' };
  const minDepth = params.minDepth ?? DEFAULT_MIN_DEPTH;
  if (!Number.isSafeInteger(minDepth) || minDepth < 1) return { ok: false, reason: 'invalid minDepth' };
  const maxDepth = params.maxDepth ?? 16;
  if (!Number.isSafeInteger(maxDepth) || maxDepth < 1) return { ok: false, reason: 'invalid maxDepth' };
  const rotations = params.rotations;
  const extra = params.commitments ?? [];
  if (!Array.isArray(rotations) || !Array.isArray(extra)) return { ok: false, reason: 'invalid input' };
  if (rotations.length > maxDepth) return { ok: false, reason: 'chain too deep' };
  if (rotations.length > MAX_CANDIDATES || extra.length > MAX_CANDIDATES) return { ok: false, reason: 'too many inputs' };
  const root = verifyCommitment(params.commitment);
  if (!root.ok) return { ok: false, reason: `commitment: ${root.reason}` };

  type Later = { value: ShadowCommitment; event: NostrEvent; attestations: unknown[] };
  const commitsByPubkey = new Map<string, Later[]>();
  const laterIds = new Set<string>();
  for (const item of extra) {
    const v = verifyCommitment(item?.commitment);
    if (!v.ok) return { ok: false, reason: `commitment: ${v.reason}` };
    if (v.value.eventId === root.value.eventId) return { ok: false, reason: 'unused commitment' };
    const list = commitsByPubkey.get(v.value.pubkey) ?? [];
    const existing = list.find((x) => x.value.eventId === v.value.eventId);
    if (existing) existing.attestations.push(item.attestation);
    else list.push({ value: v.value, event: item.commitment as NostrEvent, attestations: [item.attestation] });
    commitsByPubkey.set(v.value.pubkey, list);
    laterIds.add(v.value.eventId);
  }

  const seen = new Set<string>();
  const unique: unknown[] = [];
  for (const r of rotations) {
    const id = r && typeof r === 'object' ? (r as { id?: unknown }).id : undefined;
    if (typeof id !== 'string') return { ok: false, reason: 'malformed rotation' };
    if (!seen.has(id)) {
      seen.add(id);
      unique.push(r);
    }
  }

  const links: ShadowRotation[] = [];
  const used = new Set<string>();
  const usedCommits = new Set<string>();
  let current: Later | undefined;
  let currentValue: ShadowCommitment = root.value;
  let prev = ZERO_ID;
  for (;;) {
    const matches: ShadowRotation[] = [];
    for (const r of unique) {
      const v = verifyRotationAgainst(r, currentValue);
      if (v.ok && v.value.prev === prev) matches.push(v.value);
    }
    if (matches.length > 1) return { ok: false, reason: 'fork' };
    if (matches.length === 0) break;
    const link = matches[0];
    if (current) {
      // A later commitment authorises this link: it must have been anchored before Q-Day.
      const anchored = await anchoredBeforeQDay(current, params, minDepth);
      if (anchored !== 'ok') return { ok: false, reason: anchored };
      usedCommits.add(current.value.eventId);
    }
    if (links.length > 0 && link.createdAt <= links[links.length - 1].createdAt) {
      return { ok: false, reason: 'created_at not increasing' };
    }
    links.push(link);
    used.add(link.eventId);
    if (links.length > maxDepth) return { ok: false, reason: 'chain too deep' };
    const next = commitsByPubkey.get(link.newPubkey);
    if (!next) break;
    if (next.length > 1) return { ok: false, reason: 'ambiguous commitment' };
    current = next[0];
    currentValue = current.value;
    prev = link.eventId;
  }
  if (used.size !== unique.length) return { ok: false, reason: 'gap or unlinked rotation' };
  if (links.length === 0) return { ok: false, reason: 'no rotation' };
  if (usedCommits.size !== laterIds.size) return { ok: false, reason: 'unused commitment' };
  return { ok: true, value: { finalPubkey: links[links.length - 1].newPubkey, links } };
}

async function anchoredBeforeQDay(
  c: { event: NostrEvent; attestations: unknown[] },
  policy: TimestampPolicy,
  minDepth: number,
): Promise<'ok' | 'commitment timestamp unknown' | 'commitment not anchored before Q-Day'> {
  let unknown = false;
  for (const a of c.attestations) {
    const t = await verifyEventTimestamp({ id: c.event.id, sig: c.event.sig, kind: c.event.kind }, a, { ...policy, minDepth });
    if (t.ok) return 'ok';
    if (t.status === 'unknown') unknown = true;
  }
  return unknown ? 'commitment timestamp unknown' : 'commitment not anchored before Q-Day';
}
