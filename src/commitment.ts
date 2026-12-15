/**
 * Shadow commitment events: the Nostr key and the shadow key both sign one binding.
 */
import { sha256 } from '@noble/hashes/sha2.js';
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
import {
  SHADOW_ALGORITHM,
  commitmentMessage,
  shadowPublicKeyFromSecret,
  shadowSign,
  verifyShadowSignature,
} from './shadow.js';
import type { NostrEvent, ShadowCommitment, UnsignedEvent, VerifyResult } from './types.js';

/** Provisional, draft event kind for shadow commitments. Subject to change. */
export const KIND_SHADOW_COMMITMENT = 1340;

/** Human-readable default content. Informational only; verification ignores it. */
export const DEFAULT_COMMITMENT_CONTENT =
  'Post-quantum shadow key commitment (nostr-pq-shadow v1). See tags.';

export interface CreateCommitmentOptions {
  /** 32-byte Nostr secret key. Not retained or modified. */
  nostrSecretKey: Uint8Array;
  /** 64-byte shadow secret key. Not retained or modified. */
  shadowSecretKey: Uint8Array;
  createdAt?: number;
  content?: string;
}

/** Build the unsigned commitment event, including the shadow signature tag. */
export function buildCommitmentEvent(
  nostrPubkeyHex: string,
  shadowSecretKey: Uint8Array,
  createdAt: number = nowSeconds(),
  content: string = DEFAULT_COMMITMENT_CONTENT,
): UnsignedEvent {
  const shadowPub = shadowPublicKeyFromSecret(shadowSecretKey);
  const shadowPubHex = bytesToHex(shadowPub);
  const msg = commitmentMessage(nostrPubkeyHex, shadowPubHex);
  const sig = shadowSign(msg, shadowSecretKey);
  return {
    pubkey: nostrPubkeyHex,
    created_at: createdAt,
    kind: KIND_SHADOW_COMMITMENT,
    tags: [
      ['shadow', shadowPubHex, SHADOW_ALGORITHM],
      ['shadow-hash', bytesToHex(sha256(shadowPub))],
      ['shadow-sig', bytesToBase64(sig)],
    ],
    content,
  };
}

/** Create and sign a commitment event with both keys. */
export function createCommitment(opts: CreateCommitmentOptions): NostrEvent {
  const pubkey = getPublicKeyHex(opts.nostrSecretKey);
  const unsigned = buildCommitmentEvent(pubkey, opts.shadowSecretKey, opts.createdAt, opts.content);
  const signed = signEvent(unsigned, opts.nostrSecretKey);
  if (eventByteLength(signed) > MAX_EVENT_BYTES) throw new Error('commitment exceeds MAX_EVENT_BYTES');
  return signed;
}

/**
 * Verify a commitment event: shape, size, kind, Schnorr signature, tag consistency,
 * and the shadow signature over the binding. Never throws.
 *
 * Note: this proves both keys signed the binding. It does NOT prove *when*. Use
 * the NIP-03 helpers to establish that the commitment predates Q-Day.
 */
export function verifyCommitment(event: unknown): VerifyResult<ShadowCommitment> {
  try {
    if (!verifyEventSignature(event)) return { ok: false, reason: 'invalid event or signature' };
    const e = event as NostrEvent;
    if (e.kind !== KIND_SHADOW_COMMITMENT) return { ok: false, reason: 'wrong kind' };
    if (eventByteLength(e) > MAX_EVENT_BYTES) return { ok: false, reason: 'event too large' };
    const [, shadowPubHex, alg] = getSingleTag(e, 'shadow');
    if (alg !== SHADOW_ALGORITHM) return { ok: false, reason: 'unsupported algorithm' };
    const shadowPub = hexToBytes(shadowPubHex, 32, 'shadow pubkey');
    const [, hashHex] = getSingleTag(e, 'shadow-hash');
    if (hashHex !== bytesToHex(sha256(shadowPub))) return { ok: false, reason: 'shadow-hash mismatch' };
    const [, sigB64] = getSingleTag(e, 'shadow-sig');
    const sig = base64ToBytes(sigB64, 'shadow-sig');
    const msg = commitmentMessage(e.pubkey, shadowPubHex);
    if (!verifyShadowSignature(sig, msg, shadowPub)) return { ok: false, reason: 'invalid shadow signature' };
    return {
      ok: true,
      value: {
        eventId: e.id,
        pubkey: e.pubkey,
        shadowPubkey: shadowPubHex,
        algorithm: alg,
        createdAt: e.created_at,
      },
    };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'malformed commitment' };
  }
}
