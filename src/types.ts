/** Shared types. */

export interface UnsignedEvent {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}

export interface NostrEvent extends UnsignedEvent {
  id: string;
  sig: string;
}

/** An SLH-DSA shadow keypair. The secret key is 64 bytes and must never leave the holder. */
export interface ShadowKeyPair {
  /** 32-byte SLH-DSA-SHA2-128f public key. */
  publicKey: Uint8Array;
  /** 64-byte SLH-DSA-SHA2-128f secret key. Zeroise with `zeroize()` when done. */
  secretKey: Uint8Array;
}

/** Result of a verification call. `ok: false` always carries a short reason. */
export type VerifyResult<T> = { ok: true; value: T } | { ok: false; reason: string };

/** Parsed, verified shadow commitment. */
export interface ShadowCommitment {
  eventId: string;
  /** Nostr x-only public key (hex) that made the commitment. */
  pubkey: string;
  /** Shadow public key (hex). */
  shadowPubkey: string;
  /** Algorithm identifier, currently always `slh-dsa-sha2-128f`. */
  algorithm: string;
  createdAt: number;
}

/** Parsed, verified shadow-authorised rotation. */
export interface ShadowRotation {
  eventId: string;
  oldPubkey: string;
  newPubkey: string;
  shadowPubkey: string;
  commitmentId: string;
  createdAt: number;
}
