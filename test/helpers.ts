import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { OTS_HEADER_MAGIC, hexToBytes } from '../src/index.js';

export const nsec = (n: number) => sha256(new Uint8Array([n, 1, 2, 3]));
export const seed48 = (n: number) => new Uint8Array(48).fill(n);
export const randomNsec = () => schnorr.utils.randomSecretKey();

/** Synthetic OTS file: header + sha256 op + digest + opaque tail (not a real Bitcoin proof). */
export function fakeOtsProof(idHex: string, tail = new Uint8Array([0x00, 0x05, 0x88, 0x96, 0x0d])): Uint8Array {
  const d = hexToBytes(idHex, 32);
  const out = new Uint8Array(OTS_HEADER_MAGIC.length + 2 + 32 + tail.length);
  out.set(OTS_HEADER_MAGIC, 0);
  out[OTS_HEADER_MAGIC.length] = 0x01;
  out[OTS_HEADER_MAGIC.length + 1] = 0x08;
  out.set(d, OTS_HEADER_MAGIC.length + 2);
  out.set(tail, OTS_HEADER_MAGIC.length + 34);
  return out;
}
