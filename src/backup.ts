/**
 * Backup encoding for the 32-byte shadow root: bech32 (BIP-173) with HRP `pqshadowsec`.
 * Mirrors the nsec style. The root is independent random entropy, never derived from
 * a Nostr key.
 */
import { assertBytes } from './event.js';
import { SHADOW_ROOT_BYTES } from './shadow.js';

/** Human-readable part for an encoded shadow root. */
export const SHADOW_ROOT_HRP = 'pqshadowsec';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data: ArrayLike<number>, from: number, to: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (let i = 0; i < data.length; i++) {
    const v = data[i];
    if (v < 0 || v >> from !== 0) throw new Error('invalid value');
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    throw new Error('non-canonical padding');
  }
  return out;
}

/** Encode a 32-byte shadow root as `pqshadowsec1...`. */
export function encodeShadowRoot(root: Uint8Array): string {
  assertBytes(root, SHADOW_ROOT_BYTES, 'shadow root');
  const data = convertBits(root, 8, 5, true);
  const values = [...hrpExpand(SHADOW_ROOT_HRP), ...data, 0, 0, 0, 0, 0, 0];
  const mod = polymod(values) ^ 1;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return SHADOW_ROOT_HRP + '1' + [...data, ...checksum].map((d) => CHARSET[d]).join('');
}

/** Decode a `pqshadowsec1...` string. Strict: lowercase only, correct HRP, checksum and padding. */
export function decodeShadowRoot(str: unknown): Uint8Array {
  if (typeof str !== 'string' || str.length > 90) throw new TypeError('shadow root: expected bech32 string');
  if (str !== str.toLowerCase()) throw new Error('shadow root: must be lowercase');
  const pos = str.lastIndexOf('1');
  if (pos < 1 || pos + 7 > str.length) throw new Error('shadow root: malformed bech32');
  const hrp = str.slice(0, pos);
  if (hrp !== SHADOW_ROOT_HRP) throw new Error('shadow root: wrong prefix');
  const data: number[] = [];
  for (const ch of str.slice(pos + 1)) {
    const d = CHARSET.indexOf(ch);
    if (d === -1) throw new Error('shadow root: invalid character');
    data.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...data]) !== 1) throw new Error('shadow root: bad checksum');
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (bytes.length !== SHADOW_ROOT_BYTES) throw new Error('shadow root: wrong length');
  return Uint8Array.from(bytes);
}
