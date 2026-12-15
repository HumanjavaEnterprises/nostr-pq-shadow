/**
 * Post-Q-Day key rotation authorised by the shadow key.
 *
 * The rotation event is published and Schnorr-signed by the NEW key (proving the new
 * key is held). Authority comes from the shadow signature, which binds old pubkey,
 * new pubkey, shadow pubkey and the commitment event id. The old key's signature is
 * deliberately not required: after Q-Day it proves nothing.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from './encoding.js';
import {
  MAX_EVENT_BYTES,
  eventByteLength,
  getPublicKeyHex,
  getSingleTag,
  nowSeconds,
  signEvent,
  verifyEventSignature,
} from './event.js';
import { verifyCommitment } from './commitment.js';
import { rotationMessage, shadowPublicKeyFromSecret, shadowSign, verifyShadowSignature } from './shadow.js';
import type { NostrEvent, ShadowRotation, VerifyResult } from './types.js';


/** Provisional, draft event kind for shadow-authorised rotations. Subject to change. */
export const KIND_SHADOW_ROTATION = 1341;

export interface CreateRotationOptions {
  /** The verified commitment event that bound the old key to the shadow key. */
  commitment: NostrEvent;
  /** 64-byte shadow secret key. Not retained or modified. */
  shadowSecretKey: Uint8Array;
  /** 32-byte secret key of the NEW Nostr identity. Not retained or modified. */
  newNostrSecretKey: Uint8Array;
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
  const msg = rotationMessage(c.value.pubkey, newPubkey, shadowPubHex, c.value.eventId);
  const sig = shadowSign(msg, opts.shadowSecretKey);
  const signed = signEvent(
    {
      pubkey: newPubkey,
      created_at: opts.createdAt ?? nowSeconds(),
      kind: KIND_SHADOW_ROTATION,
      tags: [
        ['p', c.value.pubkey],
        ['e', c.value.eventId],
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

/**
 * Verify a rotation against its commitment. Never throws.
 *
 * Callers MUST separately establish that the commitment predates Q-Day (see
 * `verifyCommitmentTimestamp`); otherwise an attacker who can forge Schnorr
 * signatures could publish a fresh commitment to their own shadow key.
 */
export function verifyRotation(rotation: unknown, commitment: unknown): VerifyResult<ShadowRotation> {
  try {
    const c = verifyCommitment(commitment);
    if (!c.ok) return { ok: false, reason: `commitment: ${c.reason}` };
    if (!verifyEventSignature(rotation)) return { ok: false, reason: 'invalid event or signature' };
    const r = rotation as NostrEvent;
    if (r.kind !== KIND_SHADOW_ROTATION) return { ok: false, reason: 'wrong kind' };
    if (eventByteLength(r) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    const [, oldPk] = getSingleTag(r, 'p');
    const [, commitId] = getSingleTag(r, 'e');
    const [, shadowPubHex] = getSingleTag(r, 'shadow');
    const [, sigB64] = getSingleTag(r, 'shadow-sig');
    if (oldPk !== c.value.pubkey) return { ok: false, reason: 'old pubkey does not match commitment' };
    if (commitId !== c.value.eventId) return { ok: false, reason: 'commitment id mismatch' };
    if (shadowPubHex !== c.value.shadowPubkey) return { ok: false, reason: 'shadow key mismatch' };
    if (r.pubkey === oldPk) return { ok: false, reason: 'new key equals old key' };
    const msg = rotationMessage(oldPk, r.pubkey, shadowPubHex, commitId);
    const sig = base64ToBytes(sigB64, 'shadow-sig');
    if (!verifyShadowSignature(sig, msg, hexToBytes(shadowPubHex, 32))) {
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
        createdAt: r.created_at,
      },
    };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed rotation' };
  }
}
