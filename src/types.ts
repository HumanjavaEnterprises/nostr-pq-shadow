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
  /** 32-byte SLH-DSA public key. */
  publicKey: Uint8Array;
  /** 64-byte SLH-DSA secret key. Zeroise with `destroyShadowKey()` when done. */
  secretKey: Uint8Array;
}

/** A freshly generated shadow key: the 32-byte backup root plus the keypair derived from it. */
export interface ShadowKeyMaterial {
  /** 32 bytes of independent random entropy. Back this up; it rebuilds the keypair. */
  root: Uint8Array;
  keypair: ShadowKeyPair;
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
  /** Algorithm name from the `shadow` tag, bound into the signed message. */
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
  /** Previous rotation id in the chain, or 64 zeros for the first rotation. */
  prev: string;
  /** Signed, display only. Never used for ordering. */
  createdAt: number;
}

/** Parsed, verified pre-Q-Day revocation of a shadow key. */
export interface ShadowRevocation {
  eventId: string;
  pubkey: string;
  shadowPubkey: string;
  commitmentId: string;
  /** Replacement commitment id, or undefined when none was named. */
  replacementId: string | undefined;
  createdAt: number;
}
