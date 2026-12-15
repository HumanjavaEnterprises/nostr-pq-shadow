import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { OTS_HEADER_MAGIC, hexToBytes, shadowKeyFromRoot, signEvent, type NostrEvent } from '../src/index.js';

export const nsec = (n: number) => sha256(new Uint8Array([n, 1, 2, 3]));
export const root32 = (n: number) => new Uint8Array(32).fill(n);
export const shadowKey = (n: number) => shadowKeyFromRoot(root32(n));
export const randomNsec = () => schnorr.utils.randomSecretKey();

/** Synthetic OTS file: header + sha256 op + digest + opaque tail (not a real Bitcoin proof). */
export function fakeOtsProof(digest: string | Uint8Array, tail = new Uint8Array([0x00, 0x05, 0x88, 0x96, 0x0d])): Uint8Array {
  const d = typeof digest === 'string' ? hexToBytes(digest, 32) : digest;
  const out = new Uint8Array(OTS_HEADER_MAGIC.length + 2 + 32 + tail.length);
  out.set(OTS_HEADER_MAGIC, 0);
  out[OTS_HEADER_MAGIC.length] = 0x01;
  out[OTS_HEADER_MAGIC.length + 1] = 0x08;
  out.set(d, OTS_HEADER_MAGIC.length + 2);
  out.set(tail, OTS_HEADER_MAGIC.length + 34);
  return out;
}

/** Copy an event, mutate it, and re-sign with `sk` (so only the mutation differs). */
export function resign(e: NostrEvent, mutate: (c: NostrEvent) => void, sk: Uint8Array): NostrEvent {
  const c: NostrEvent = JSON.parse(JSON.stringify(e));
  mutate(c);
  const { id: _i, sig: _s, ...u } = c;
  return signEvent(u, sk);
}
