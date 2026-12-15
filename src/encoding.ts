/**
 * Small, strict encoding helpers. No dependency beyond @noble/hashes.
 */
import { bytesToHex, hexToBytes as nobleHexToBytes } from '@noble/hashes/utils.js';

export { bytesToHex };

const HEX_RE = /^(?:[0-9a-f]{2})*$/;

/** Strict lowercase hex decode with optional exact length (in bytes). */
export function hexToBytes(hex: unknown, length?: number, label = 'hex'): Uint8Array {
  if (typeof hex !== 'string' || !HEX_RE.test(hex)) {
    throw new TypeError(`${label}: expected lowercase hex string`);
  }
  if (length !== undefined && hex.length !== length * 2) {
    throw new TypeError(`${label}: expected ${length} bytes`);
  }
  return nobleHexToBytes(hex);
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const B64_LOOKUP = (() => {
  const t = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64.length; i++) t[B64.charCodeAt(i)] = i;
  return t;
})();

/** Standard (RFC 4648, padded) base64 encode. */
export function bytesToBase64(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + '==';
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + '=';
  }
  return out;
}

/** Strict canonical base64 decode (padded, no whitespace). Throws on malformed input. */
export function base64ToBytes(b64: unknown, label = 'base64'): Uint8Array {
  if (typeof b64 !== 'string' || !B64_RE.test(b64)) {
    throw new TypeError(`${label}: expected canonical base64 string`);
  }
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((b64.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < b64.length; i += 4) {
    const a = B64_LOOKUP[b64.charCodeAt(i)];
    const b = B64_LOOKUP[b64.charCodeAt(i + 1)];
    const c = b64[i + 2] === '=' ? 0 : B64_LOOKUP[b64.charCodeAt(i + 2)];
    const d = b64[i + 3] === '=' ? 0 : B64_LOOKUP[b64.charCodeAt(i + 3)];
    const n = (a << 18) | (b << 12) | (c << 6) | d;
    if (o < out.length) out[o++] = (n >> 16) & 255;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  // Reject non-canonical encodings (non-zero trailing bits).
  if (bytesToBase64(out) !== b64) throw new TypeError(`${label}: non-canonical base64`);
  return out;
}

/** Overwrite a buffer with zeros. Best effort: JS engines may hold copies. */
export function zeroize(...bufs: (Uint8Array | undefined | null)[]): void {
  for (const b of bufs) if (b) b.fill(0);
}
