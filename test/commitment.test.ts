import { describe, it, expect } from 'vitest';
import {
  KIND_SHADOW_COMMITMENT,
  MAX_EVENT_BYTES,
  bytesToHex,
  createCommitment,
  eventByteLength,
  generateShadowKey,
  getPublicKeyHex,
  signEvent,
  verifyCommitment,
  verifyEventSignature,
  type NostrEvent,
} from '../src/index.js';
import { nsec, seed48 } from './helpers.js';

const sk = nsec(1);
const shadow = generateShadowKey(seed48(1));
const ev = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, createdAt: 1_700_000_000 });

function resign(e: NostrEvent, mutate: (u: NostrEvent) => void): NostrEvent {
  const c: NostrEvent = JSON.parse(JSON.stringify(e));
  mutate(c);
  const { id: _i, sig: _s, ...u } = c;
  return signEvent(u, sk);
}

describe('createCommitment', () => {
  it('produces a valid kind 1340 event signed by the nsec', () => {
    expect(ev.kind).toBe(KIND_SHADOW_COMMITMENT);
    expect(ev.pubkey).toBe(getPublicKeyHex(sk));
    expect(verifyEventSignature(ev)).toBe(true);
  });
  it('carries shadow pubkey, hash and signature tags', () => {
    expect(ev.tags.map((t) => t[0])).toEqual(['shadow', 'shadow-hash', 'shadow-sig']);
    expect(ev.tags[0][1]).toBe(bytesToHex(shadow.publicKey));
    expect(ev.tags[0][2]).toBe('slh-dsa-sha2-128f');
  });
  it('stays within size bounds', () => {
    const n = eventByteLength(ev);
    expect(n).toBeGreaterThan(22_000);
    expect(n).toBeLessThan(MAX_EVENT_BYTES);
  });
  it('does not mutate the caller secrets', () => {
    expect(sk).toEqual(nsec(1));
    expect(shadow.secretKey).toEqual(generateShadowKey(seed48(1)).secretKey);
  });
  it('rejects oversized content', () => {
    expect(() =>
      createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadow.secretKey, content: 'x'.repeat(50_000) }),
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
    }
  });
  it('rejects a broken Schnorr signature or id', () => {
    expect(verifyCommitment({ ...ev, sig: '00'.repeat(64) }).ok).toBe(false);
    expect(verifyCommitment({ ...ev, content: 'changed' }).ok).toBe(false);
  });
  it('rejects swapped shadow pubkey even when re-signed by the nsec', () => {
    const other = bytesToHex(generateShadowKey(seed48(2)).publicKey);
    const bad = resign(ev, (c) => (c.tags[0][1] = other));
    const r = verifyCommitment(bad);
    expect(r.ok).toBe(false);
  });
  it('rejects shadow-hash mismatch', () => {
    const r = verifyCommitment(resign(ev, (c) => (c.tags[1][1] = '00'.repeat(32))));
    expect(r).toEqual({ ok: false, reason: 'shadow-hash mismatch' });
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
        const s = c.tags[2][1];
        c.tags[2][1] = (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
      }),
    );
    expect(r.ok).toBe(false);
  });
  it('rejects wrong kind, unknown algorithm, duplicate or missing tags', () => {
    expect(verifyCommitment(resign(ev, (c) => (c.kind = 1))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => (c.tags[0][2] = 'ml-dsa-44'))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => c.tags.push([...c.tags[0]]))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => c.tags.splice(2, 1))).ok).toBe(false);
    expect(verifyCommitment(resign(ev, (c) => (c.tags[2][1] = 'not base64!'))).ok).toBe(false);
  });
  it('never throws on garbage', () => {
    for (const g of [null, undefined, 1, 'x', {}, [], { ...ev, tags: 'x' }, { ...ev, created_at: -1 }]) {
      expect(verifyCommitment(g).ok).toBe(false);
    }
  });
});
