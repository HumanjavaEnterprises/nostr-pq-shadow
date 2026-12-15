/**
 * Pre-Q-Day revocation of a shadow key, optionally naming a replacement commitment.
 *
 * A revocation is authored (Schnorr-signed) by the Nostr key that made the commitment
 * and also signed by the old shadow key. It only has effect if it is anchored in
 * Bitcoin before Q-Day (see `resolveStanding`).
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
  revocationMessage,
  shadowPublicKeyFromSecret,
  shadowSign,
  verifyShadowSignature,
} from './shadow.js';
import type { NostrEvent, ShadowCommitment, ShadowRevocation, VerifyResult } from './types.js';

/** Provisional, draft event kind for shadow key revocations. Subject to change. */
export const KIND_SHADOW_REVOCATION = 1342;

export interface CreateRevocationOptions {
  /** The commitment whose shadow key is revoked. */
  commitment: NostrEvent;
  /** 32-byte Nostr secret key that made the commitment. Not retained or modified. */
  nostrSecretKey: Uint8Array;
  /** 64-byte old shadow secret key. Not retained or modified. */
  shadowSecretKey: Uint8Array;
  /** Optional replacement commitment by the same Nostr key. */
  replacement?: NostrEvent;
  createdAt?: number;
  content?: string;
}

/** Create a dual-signed revocation. */
export function createRevocation(opts: CreateRevocationOptions): NostrEvent {
  const c = verifyCommitment(opts.commitment);
  if (!c.ok) throw new Error(`createRevocation: commitment invalid (${c.reason})`);
  const pubkey = getPublicKeyHex(opts.nostrSecretKey);
  if (pubkey !== c.value.pubkey) throw new Error('createRevocation: nostr key does not match commitment');
  const shadowPubHex = bytesToHex(shadowPublicKeyFromSecret(opts.shadowSecretKey));
  if (shadowPubHex !== c.value.shadowPubkey) throw new Error('createRevocation: shadow key does not match commitment');
  let replacementId = ZERO_ID;
  if (opts.replacement) {
    const r = verifyCommitment(opts.replacement);
    if (!r.ok) throw new Error(`createRevocation: replacement invalid (${r.reason})`);
    if (r.value.pubkey !== pubkey) throw new Error('createRevocation: replacement is for another key');
    if (r.value.shadowPubkey === shadowPubHex) throw new Error('createRevocation: replacement reuses the revoked shadow key');
    replacementId = r.value.eventId;
  }
  const msg = revocationMessage(shadowPubHex, c.value.eventId, replacementId);
  const sig = shadowSign('revoke', msg, opts.shadowSecretKey, c.value.algorithm);
  const tags = [['e', c.value.eventId], ['shadow', shadowPubHex]];
  if (replacementId !== ZERO_ID) tags.push(['replacement', replacementId]);
  tags.push(['shadow-sig', bytesToBase64(sig)]);
  const signed = signEvent(
    {
      pubkey,
      created_at: opts.createdAt ?? nowSeconds(),
      kind: KIND_SHADOW_REVOCATION,
      tags,
      content: opts.content ?? '',
    },
    opts.nostrSecretKey,
  );
  if (eventByteLength(signed) > MAX_EVENT_BYTES) throw new Error('revocation exceeds MAX_EVENT_BYTES');
  return signed;
}

/** @internal Verify a revocation against an already verified commitment. */
export function verifyRevocationAgainst(revocation: unknown, c: ShadowCommitment): VerifyResult<ShadowRevocation> {
  try {
    if (!isEventShape(revocation)) return { ok: false, reason: 'invalid event or signature' };
    if (eventByteLength(revocation) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    if (!verifyEventSignature(revocation)) return { ok: false, reason: 'invalid event or signature' };
    const r = revocation as NostrEvent;
    if (r.kind !== KIND_SHADOW_REVOCATION) return { ok: false, reason: 'wrong kind' };
    if (eventByteLength(r) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    if (r.pubkey !== c.pubkey) return { ok: false, reason: 'author does not match commitment' };
    const [, commitId] = getSingleTag(r, 'e');
    const [, shadowPubHex] = getSingleTag(r, 'shadow');
    const [, sigB64] = getSingleTag(r, 'shadow-sig');
    const repl = r.tags.filter((t) => t[0] === 'replacement');
    if (repl.length > 1) return { ok: false, reason: 'multiple replacement tags' };
    const replacementId = repl.length === 1 ? repl[0][1] : undefined;
    if (replacementId !== undefined) {
      hexToBytes(replacementId, 32, 'replacement');
      if (replacementId === ZERO_ID) return { ok: false, reason: 'bad replacement tag' };
    }
    if (commitId !== c.eventId) return { ok: false, reason: 'commitment id mismatch' };
    if (shadowPubHex !== c.shadowPubkey) return { ok: false, reason: 'shadow key mismatch' };
    const msg = revocationMessage(shadowPubHex, commitId, replacementId ?? ZERO_ID);
    const sig = base64ToBytes(sigB64, 'shadow-sig');
    if (!verifyShadowSignature('revoke', sig, msg, hexToBytes(shadowPubHex, 32), c.algorithm)) {
      return { ok: false, reason: 'invalid shadow signature' };
    }
    return {
      ok: true,
      value: {
        eventId: r.id,
        pubkey: r.pubkey,
        shadowPubkey: shadowPubHex,
        commitmentId: commitId,
        replacementId,
        createdAt: r.created_at,
      },
    };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed revocation' };
  }
}

/**
 * Verify a revocation against the commitment it revokes. Checks the author is the
 * commitment's Nostr key and the shadow signature is by the committed shadow key.
 * Does not check timing; see `resolveStanding`. Never throws.
 */
export function verifyRevocation(revocation: unknown, commitment: unknown): VerifyResult<ShadowRevocation> {
  const c = verifyCommitment(commitment);
  if (!c.ok) return { ok: false, reason: `commitment: ${c.reason}` };
  return verifyRevocationAgainst(revocation, c.value);
}
