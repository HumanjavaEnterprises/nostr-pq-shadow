import { describe, it, expect } from 'vitest';
import {
  KIND_SHADOW_COMMITMENT,
  bytesToHex,
  createCommitment,
  eventByteLength,
  getPublicKeyHex,
  signEvent,
  verifyCommitment,
  verifyEventSignature,
} from '../src/index.js';
import { nsec, resign as resignWith, shadowKey } from './helpers.js';

const sk = nsec(1);
const shadow = shadowKey(1);
const ev = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, createdAt: 1_700_000_000 });
const resign = (e: typeof ev, f: (c: typeof ev) => void) => resignWith(e, f, sk);

describe('createCommitment', () => {
  it('produces a valid kind 1340 event signed by the nsec', () => {
    expect(ev.kind).toBe(KIND_SHADOW_COMMITMENT);
    expect(ev.pubkey).toBe(getPublicKeyHex(sk));
    expect(verifyEventSignature(ev)).toBe(true);
  });
  it('carries the full shadow key with alg name, and the signature; no shadow-hash', () => {
    expect(ev.tags.map((t) => t[0])).toEqual(['shadow', 'shadow-sig']);
    expect(ev.tags[0][1]).toBe(bytesToHex(shadow.publicKey));
    expect(ev.tags[0][2]).toBe('slh-dsa-sha2-128s');
  });
  it('is under 12KB on the wire', () => {
    const n = eventByteLength(ev);
    expect(n).toBeGreaterThan(10_000);
    expect(n).toBeLessThan(12_000);
  });
  it('does not mutate the caller secrets', () => {
    expect(sk).toEqual(nsec(1));
    expect(shadow.secretKey).toEqual(shadowKey(1).secretKey);
  });
  it('rejects oversized content', () => {
    expect(() =>
      createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, content: 'x'.repeat(60_000) }),
    ).toThrow(/MAX_EVENT_BYTES/);
  });
  it('rejects bad secret lengths', () => {
    expect(() => createCommitment({ nostrSecretKey: new Uint8Array(31), shadowSecretKey: shadow.secretKey })).toThrow();
    expect(() => createCommitment({ nostrSecretKey: sk, shadowSecretKey: new Uint8Array(63) })).toThrow();
  });
});

describe('verifyCommitment', () => {
  it('accepts a genuine commitment', () => {
    const r = verifyCommitment(ev);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.pubkey).toBe(ev.pubkey);
      expect(r.value.shadowPubkey).toBe(bytesToHex(shadow.publicKey));
      expect(r.value.eventId).toBe(ev.id);
      expect(r.value.algorithm).toBe('slh-dsa-sha2-128s');
    }
  });
  it('ignores a legacy shadow-hash tag (accepted, not checked)', () => {
    const withHash = resign(ev, (c) => c.tags.splice(1, 0, ['shadow-hash', '00'.repeat(32)]));
    expect(verifyCommitment(withHash).ok).toBe(true);
  });
  it('rejects a broken Schnorr signature or id', () => {
    expect(verifyCommitment({ ...ev, sig: '00'.repeat(64) }).ok).toBe(false);
    expect(verifyCommitment({ ...ev, content: 'changed' }).ok).toBe(false);
  });
  it('rejects swapped shadow pubkey even when re-signed by the nsec', () => {
    const other = bytesToHex(shadowKey(2).publicKey);
    expect(verifyCommitment(resign(ev, (c) => (c.tags[0][1] = other))).ok).toBe(false);
  });
  it('rejects an alg tag swapped to 128f against a 128s signature', () => {
    expect(verifyCommitment(resign(ev, (c) => (c.tags[0][2] = 'slh-dsa-sha2-128f')))).toEqual({
      ok: false,
      reason: 'unsupported algorithm',
    });
  });
  it('rejects unknown or missing algorithm names', () => {
    expect(verifyCommitment(resign(ev, (c) => (c.tags[0][2] = 'ml-dsa-44')))).toEqual({
      ok: false,
      reason: 'unsupported algorithm',
    });
    expect(verifyCommitment(resign(ev, (c) => c.tags[0].pop())).ok).toBe(false);
  });
  it('rejects a shadow signature replayed under another npub', () => {
    const sk2 = nsec(2);
    const { id: _i, sig: _s, ...u } = ev;
    const stolen = signEvent({ ...u, pubkey: getPublicKeyHex(sk2) }, sk2);
    expect(verifyCommitment(stolen)).toEqual({ ok: false, reason: 'invalid shadow signature' });
  });
  it('rejects tampered shadow signature bytes', () => {
    const r = verifyCommitment(
      resign(ev, (c) => {
        const s = c.tags[1][1];
        c.tags[1][1] = (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
      }),
    );
    expect(r.ok).toBe(false);
  });
  it('rejects wrong kind, duplicate or missing tags, bad base64', () => {
    expect(verifyCommitment(resign(ev, (c) => (c.kind = 1))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => c.tags.push([...c.tags[0]]))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => c.tags.splice(1, 1))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => (c.tags[1][1] = 'not base64!'))).ok).toBe(false);
  });
  it('never throws on garbage', () => {
    for (const g of [null, undefined, 1, 'x', {}, [], { ...ev, tags: 'x' }, { ...ev, created_at: -1 }]) {
      expect(verifyCommitment(g).ok).toBe(false);
    }
  });
});
