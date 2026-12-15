/**
 * Minimal NIP-01 event hashing, signing and verification (BIP-340 Schnorr).
 */
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { bytesToHex, hexToBytes, zeroize } from './encoding.js';
import type { NostrEvent, UnsignedEvent } from './types.js';

/** Soft upper bound for serialized events produced or accepted by this library. */
export const MAX_EVENT_BYTES = 64 * 1024;

/** NIP-01 serialization: [0, pubkey, created_at, kind, tags, content]. */
export function serializeEvent(e: UnsignedEvent): string {
  return JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content]);
}

/** NIP-01 event id (hex sha256 of the serialization). */
export function getEventHash(e: UnsignedEvent): string {
  return bytesToHex(sha256(utf8ToBytes(serializeEvent(e))));
}

/** x-only public key (hex) for a 32-byte secret key. */
export function getPublicKeyHex(secretKey: Uint8Array): string {
  assertBytes(secretKey, 32, 'nostr secret key');
  return bytesToHex(schnorr.getPublicKey(secretKey));
}

/**
 * Sign an unsigned event with a 32-byte Nostr secret key. The event's pubkey must
 * match the key. Returns a new object; the caller keeps ownership of the secret.
 */
export function signEvent(e: UnsignedEvent, secretKey: Uint8Array): NostrEvent {
  assertBytes(secretKey, 32, 'nostr secret key');
  const pk = getPublicKeyHex(secretKey);
  if (pk !== e.pubkey) throw new Error('signEvent: secret key does not match event pubkey');
  const id = getEventHash(e);
  const idBytes = hexToBytes(id, 32);
  const sig = bytesToHex(schnorr.sign(idBytes, secretKey));
  zeroize(idBytes);
  return { ...e, tags: e.tags.map((t) => [...t]), id, sig };
}

/** Structural check of a NIP-01 event shape. */
export function isEventShape(e: unknown): e is NostrEvent {
  if (!e || typeof e !== 'object') return false;
  const o = e as Record<string, unknown>;
  return (
    typeof o.id === 'string' &&
    typeof o.pubkey === 'string' &&
    typeof o.sig === 'string' &&
    typeof o.content === 'string' &&
    Number.isSafeInteger(o.created_at) &&
    (o.created_at as number) >= 0 &&
    Number.isSafeInteger(o.kind) &&
    (o.kind as number) >= 0 &&
    Array.isArray(o.tags) &&
    o.tags.every((t) => Array.isArray(t) && t.every((x) => typeof x === 'string'))
  );
}

/** Verify id and Schnorr signature of an event. Never throws; returns false on anything malformed. */
export function verifyEventSignature(e: unknown): boolean {
  try {
    if (!isEventShape(e)) return false;
    if (getEventHash(e) !== e.id) return false;
    return schnorr.verify(hexToBytes(e.sig, 64), hexToBytes(e.id, 32), hexToBytes(e.pubkey, 32));
  } catch {
    return false;
  }
}

/** Byte length of the event's JSON form as it would travel on the wire. */
export function eventByteLength(e: NostrEvent | UnsignedEvent): number {
  return utf8ToBytes(JSON.stringify(e)).length;
}

/** First tag with the given name, or undefined. */
export function getTag(e: { tags: string[][] }, name: string): string[] | undefined {
  return e.tags.find((t) => t[0] === name);
}

/** Exactly one tag with the given name, else throws. */
export function getSingleTag(e: { tags: string[][] }, name: string): string[] {
  const found = e.tags.filter((t) => t[0] === name);
  if (found.length !== 1) throw new Error(`expected exactly one "${name}" tag`);
  return found[0];
}

export function assertBytes(b: unknown, len: number, label: string): asserts b is Uint8Array {
  if (!(b instanceof Uint8Array) || b.length !== len) {
    throw new TypeError(`${label}: expected Uint8Array(${len})`);
  }
}

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}
