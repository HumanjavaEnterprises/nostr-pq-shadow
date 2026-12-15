import { describe, it, expect } from 'vitest';
import { createCommitment, getPublicKeyHex, resolveStanding, verifyCommitment, KIND_SHADOW_REVOCATION, KIND_SHADOW_COMMITMENT } from '../src/index.js';
import { nsec, shadowKey } from './helpers.js';

const sk = nsec(70);
const pk = getPublicKeyHex(sk);
const c = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadowKey(71).secretKey, createdAt: 1 });

describe('checker regressions', () => {
  it('resolveStanding does not throw on a revocation with malformed tags', async () => {
    const bad = { id: 'x', pubkey: pk, sig: 'x', kind: KIND_SHADOW_REVOCATION, created_at: 1, content: '', tags: [null] };
    const r = await resolveStanding({
      pubkey: pk,
      candidates: [{ commitment: c, attestation: null }],
      revocations: [{ revocation: bad, attestation: null }],
      verifier: () => ({ status: 'invalid' }),
      qDayHeight: 10,
      tipHeight: 20,
    });
    expect(r.status).toBe('none');
  });
  it('verifyCommitment rejects oversized input before hashing it', () => {
    const big = { ...c, kind: KIND_SHADOW_COMMITMENT, content: 'a'.repeat(70 * 1024) };
    expect(verifyCommitment(big)).toEqual({ ok: false, reason: 'event too large' });
  });
});
