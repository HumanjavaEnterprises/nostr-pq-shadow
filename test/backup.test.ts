import { describe, it, expect } from 'vitest';
import { decodeShadowRoot, encodeShadowRoot, shadowKeyFromRoot } from '../src/index.js';
import { root32 } from './helpers.js';

describe('shadow root backup (bech32 pqshadowsec)', () => {
  it('round-trips and rebuilds the same keypair', () => {
    for (const n of [0, 1, 0x7f, 0xff]) {
      const s = encodeShadowRoot(root32(n));
      expect(s.startsWith('pqshadowsec1')).toBe(true);
      expect(decodeShadowRoot(s)).toEqual(root32(n));
    }
    const s = encodeShadowRoot(root32(5));
    expect(shadowKeyFromRoot(decodeShadowRoot(s)).publicKey).toEqual(shadowKeyFromRoot(root32(5)).publicKey);
  });
  it('rejects wrong HRP, bad checksum, mixed or upper case, wrong length', () => {
    const s = encodeShadowRoot(root32(3));
    expect(() => decodeShadowRoot('nsec' + s.slice('pqshadowsec'.length))).toThrow();
    const last = s[s.length - 1] === 'q' ? 'p' : 'q';
    expect(() => decodeShadowRoot(s.slice(0, -1) + last)).toThrow(/checksum/);
    expect(() => decodeShadowRoot(s.toUpperCase())).toThrow(/lowercase/);
    expect(() => decodeShadowRoot('pqshadowsec1qqqqqqqq')).toThrow();
    expect(() => decodeShadowRoot(42)).toThrow();
    expect(() => encodeShadowRoot(new Uint8Array(31))).toThrow();
  });
  it('rejects non-canonical padding bits', () => {
    // 32 bytes -> 52 five-bit groups with 4 padding bits. Set a padding bit and fix the checksum.
    const s = encodeShadowRoot(root32(0));
    const CH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    const body = s.slice('pqshadowsec1'.length, -6).split('');
    body[body.length - 1] = CH[1];
    const reencoded = rebuild('pqshadowsec', body.map((c) => CH.indexOf(c)));
    expect(() => decodeShadowRoot(reencoded)).toThrow(/padding/);
  });
});

// Minimal bech32 checksum builder for the padding test only.
function rebuild(hrp: string, data: number[]): string {
  const CH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const pm = (v: number[]) => {
    let c = 1;
    for (const x of v) {
      const t = c >>> 25;
      c = ((c & 0x1ffffff) << 5) ^ x;
      for (let i = 0; i < 5; i++) if ((t >>> i) & 1) c ^= GEN[i];
    }
    return c >>> 0;
  };
  const exp = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const mod = pm([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const cs = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...cs].map((d) => CH[d]).join('');
}
