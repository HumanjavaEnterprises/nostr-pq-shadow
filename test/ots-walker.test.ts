import { describe, it, expect } from 'vitest';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import {
  OTS_HEADER_MAGIC,
  buildOtsAttestation,
  createCommitment,
  getPublicKeyHex,
  hexToBytes,
  signEvent,
  verifyCommitmentTimestamp,
} from '../src/index.js';
import { TAG_BITCOIN, TAG_PENDING, referenceVerifier, varbytes, varuint } from './helpers/ots-walker.js';
import { nsec, shadowKey } from './helpers.js';

// A hand-built proof in the documented OTS binary format, over a real commitment id:
// digest -> append(nonce) -> sha256 -> prepend(sibling) -> sha256 -> bitcoin attestation.
// The header is synthetic (its merkle root is the walked value); it is not a mainnet block.
const sk = nsec(80);
const commitment = createCommitment({ nostrSecretKey: sk, shadowSecretKey: shadowKey(80).secretKey, createdAt: 1 });
const digest = hexToBytes(commitment.id, 32);
const nonce = new Uint8Array(16).fill(0x11);
const sibling = new Uint8Array(32).fill(0x22);
const HEIGHT = 800_000;
const root = sha256(concatBytes(sibling, sha256(concatBytes(digest, nonce))));
const header = new Uint8Array(80);
header.set(root, 36);
header.set([0x00, 0xe1, 0xf5, 0x65], 68); // time 0x65f5e100 little endian

function build(tagHex: string, payload: number[], extra: number[] = []): Uint8Array {
  return Uint8Array.from([
    ...OTS_HEADER_MAGIC, 0x01, 0x08, ...digest,
    0xf0, ...varbytes(nonce), 0x08,
    0xf1, ...varbytes(sibling), 0x08,
    0x00, ...hexToBytes(tagHex, 8), ...varbytes(Uint8Array.from(payload)),
    ...extra,
  ]);
}

const proof = build(TAG_BITCOIN, varuint(HEIGHT));
const verifier = referenceVerifier(new Map([[HEIGHT, header]]));
const attest = (p: Uint8Array) => signEvent(buildOtsAttestation({ target: commitment, otsProof: p, pubkey: getPublicKeyHex(sk), createdAt: 2 }), sk);

describe('reference walker on a hand-built OTS path', () => {
  it('resolves to the anchoring height with a merkle root match', () => {
    expect(verifier({ digest, proof })).toEqual({ status: 'anchored', blockHeight: HEIGHT, blockTime: 0x65f5e100 });
  });
  it('works end to end through verifyCommitmentTimestamp', async () => {
    const r = await verifyCommitmentTimestamp({ commitment, attestation: attest(proof), verifier, qDayHeight: 900_000, tipHeight: 850_000 });
    expect(r.ok && r.value.blockHeight).toBe(HEIGHT);
  });
  it('a one-byte flip anywhere in the path fails', () => {
    const start = OTS_HEADER_MAGIC.length + 2 + 32;
    for (let i = start; i < proof.length; i++) {
      const bad = proof.slice();
      bad[i] ^= 0x01;
      expect(verifier({ digest, proof: bad }).status).not.toBe('anchored');
    }
  });
  it('no recognised bitcoin attestation (unknown notary or calendar only) gives pending, not unchecked', () => {
    expect(verifier({ digest, proof: build('0102030405060708', [1, 2]) })).toEqual({ status: 'pending' });
    expect(verifier({ digest, proof: build(TAG_PENDING, [...varbytes(new TextEncoder().encode('https://c.example'))]) })).toEqual({
      status: 'pending',
    });
  });
  it('a bitcoin attestation with no trusted header is unchecked; trailing bytes are invalid', () => {
    expect(referenceVerifier(new Map())({ digest, proof })).toEqual({ status: 'unchecked', blockHeight: HEIGHT });
    expect(verifier({ digest, proof: Uint8Array.from([...proof, 0x00]) })).toEqual({ status: 'invalid' });
  });
  it('a lower unchecked bitcoin attestation beside an anchored one is unchecked, not anchored', () => {
    const two = Uint8Array.from([
      ...OTS_HEADER_MAGIC, 0x01, 0x08, ...digest,
      0xff, 0x00, ...hexToBytes(TAG_BITCOIN, 8), ...varbytes(Uint8Array.from(varuint(HEIGHT - 10))),
      0xf0, ...varbytes(nonce), 0x08,
      0xf1, ...varbytes(sibling), 0x08,
      0x00, ...hexToBytes(TAG_BITCOIN, 8), ...varbytes(Uint8Array.from(varuint(HEIGHT))),
    ]);
    expect(verifier({ digest, proof: two })).toEqual({ status: 'unchecked', blockHeight: HEIGHT - 10 });
  });
  it('enforces walker bounds on message size and node count', () => {
    const big = new Uint8Array(4097);
    expect(verifier({ digest, proof: Uint8Array.from([...OTS_HEADER_MAGIC, 0x01, 0x08, ...digest, 0xf0, ...varbytes(big), 0x08, 0x00, ...hexToBytes(TAG_PENDING, 8), 0x00]) })).toEqual({ status: 'invalid' });
    const fork = [] as number[];
    for (let i = 0; i < 4100; i++) fork.push(0xff, 0x00, ...hexToBytes(TAG_PENDING, 8), 0x00);
    expect(verifier({ digest, proof: Uint8Array.from([...OTS_HEADER_MAGIC, 0x01, 0x08, ...digest, ...fork, 0x00, ...hexToBytes(TAG_PENDING, 8), 0x00]) })).toEqual({ status: 'invalid' });
  });
});
