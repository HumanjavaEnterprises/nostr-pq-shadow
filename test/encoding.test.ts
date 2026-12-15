import { describe, it, expect } from 'vitest';
import { base64ToBytes, bytesToBase64, hexToBytes, zeroize } from '../src/index.js';

describe('encoding', () => {
  it('base64 round-trips every length 0..64', () => {
    for (let n = 0; n <= 64; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n) & 255);
      const s = bytesToBase64(b);
      expect(s).toBe(Buffer.from(b).toString('base64'));
      expect(base64ToBytes(s)).toEqual(b);
    }
  });
  it('base64 rejects malformed and non-canonical input', () => {
    for (const bad of ['abc', 'ab=c', 'YQ', 'YR==', 'Y Q==', 'YQ==\n', '****', 42, null]) {
      expect(() => base64ToBytes(bad as any)).toThrow();
    }
  });
  it('hex is strict lowercase with length', () => {
    expect(hexToBytes('00ff', 2)).toEqual(new Uint8Array([0, 255]));
    expect(() => hexToBytes('00FF')).toThrow();
    expect(() => hexToBytes('0')).toThrow();
    expect(() => hexToBytes('00', 2)).toThrow();
    expect(() => hexToBytes(undefined)).toThrow();
  });
  it('zeroize wipes buffers and tolerates null', () => {
    const a = new Uint8Array([1, 2, 3]);
    zeroize(a, null, undefined);
    expect([...a]).toEqual([0, 0, 0]);
  });
});
