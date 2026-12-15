/**
 * Minimal OpenTimestamps reference walker, for tests only (not shipped).
 *
 * Walks a detached proof's operations from the file digest to its attestations and,
 * for Bitcoin attestations, compares the result with the merkle root of a header the
 * test supplies. Supports sha256, append, prepend and forks, which is enough to prove
 * the `OtsProofVerifier` contract on a structurally real path.
 *
 * Bounds follow SPEC.md: depth 256, 4096 nodes, 4096-byte messages, ops limited to
 * sha256, append and prepend. Unknown notaries are ignored: a proof with no Bitcoin
 * attestation is `pending`; one whose Bitcoin attestation has no trusted header is
 * `unchecked` with the least such height.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { bytesToHex, parseOtsProofHeader, type OtsVerification } from '../../src/index.js';

export const TAG_BITCOIN = '0588960d73d71901';
export const TAG_PENDING = '83dfe30d2ef90c8e';
export const MAX_DEPTH = 256;
export const MAX_NODES = 4096;
export const MAX_MSG_BYTES = 4096;

class Reader {
  constructor(
    private b: Uint8Array,
    public pos: number,
  ) {}
  byte(): number {
    if (this.pos >= this.b.length) throw new Error('eof');
    return this.b[this.pos++];
  }
  varuint(): number {
    let v = 0;
    let shift = 0;
    for (;;) {
      const x = this.byte();
      v += (x & 0x7f) * 2 ** shift;
      if (!(x & 0x80)) return v;
      shift += 7;
      if (shift > 49) throw new Error('varuint too long');
    }
  }
  bytes(n: number): Uint8Array {
    if (this.pos + n > this.b.length) throw new Error('eof');
    const out = this.b.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  varbytes(): Uint8Array {
    return this.bytes(this.varuint());
  }
}

type Leaf = { kind: 'bitcoin'; height: number; msg: Uint8Array } | { kind: 'pending' } | { kind: 'unknown' };

type Budget = { nodes: number };

function walk(r: Reader, msg: Uint8Array, out: Leaf[], budget: Budget, depth = 0): void {
  if (depth > MAX_DEPTH) throw new Error('too deep');
  let tag = r.byte();
  while (tag === 0xff) {
    walkOne(r, r.byte(), msg, out, budget, depth);
    tag = r.byte();
  }
  walkOne(r, tag, msg, out, budget, depth);
}

function walkOne(r: Reader, tag: number, msg: Uint8Array, out: Leaf[], budget: Budget, depth: number): void {
  if (++budget.nodes > MAX_NODES) throw new Error('too many nodes');
  if (tag === 0x00) {
    const t = bytesToHex(r.bytes(8));
    const payload = new Reader(r.varbytes(), 0);
    if (t === TAG_BITCOIN) out.push({ kind: 'bitcoin', height: payload.varuint(), msg });
    else if (t === TAG_PENDING) out.push({ kind: 'pending' });
    else out.push({ kind: 'unknown' });
    return;
  }
  let next: Uint8Array;
  if (tag === 0x08) next = sha256(msg);
  else if (tag === 0xf0) next = concatBytes(msg, r.varbytes());
  else if (tag === 0xf1) next = concatBytes(r.varbytes(), msg);
  else throw new Error(`unsupported op 0x${tag.toString(16)}`);
  if (next.length > MAX_MSG_BYTES) throw new Error('message too long');
  walk(r, next, out, budget, depth + 1);
}

/** Build an OtsProofVerifier backed by a map of trusted 80-byte headers by height. */
export function referenceVerifier(headers: Map<number, Uint8Array>) {
  return ({ digest, proof }: { digest: Uint8Array; proof: Uint8Array }): OtsVerification => {
    let leaves: Leaf[];
    try {
      const h = parseOtsProofHeader(proof);
      if (bytesToHex(h.digest) !== bytesToHex(digest)) return { status: 'invalid' };
      const r = new Reader(proof, 31 + 2 + 32);
      leaves = [];
      walk(r, h.digest, leaves, { nodes: 0 });
      if (r.pos !== proof.length) return { status: 'invalid' };
    } catch {
      return { status: 'invalid' };
    }
    let best: number | undefined;
    let unchecked: number | undefined;
    for (const l of leaves) {
      if (l.kind !== 'bitcoin') continue;
      const header = headers.get(l.height);
      if (!header) {
        if (unchecked === undefined || l.height < unchecked) unchecked = l.height;
        continue;
      }
      // OTS commits to the merkle root in the header's internal byte order (bytes 36..68).
      if (bytesToHex(header.slice(36, 68)) !== bytesToHex(l.msg)) return { status: 'invalid' };
      if (best === undefined || l.height < best) best = l.height;
    }
    // A lower Bitcoin attestation that cannot be checked could be the true earliest anchor.
    if (unchecked !== undefined && (best === undefined || unchecked < best)) return { status: 'unchecked', blockHeight: unchecked };
    if (best !== undefined) {
      const header = headers.get(best)!;
      const time = header[68] | (header[69] << 8) | (header[70] << 16) | (header[71] * 2 ** 24);
      return { status: 'anchored', blockHeight: best, blockTime: time };
    }
    return { status: 'pending' };
  };
}

/** Encode helpers for hand-building proofs from the documented format. */
export function varuint(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
}
export function varbytes(b: Uint8Array): number[] {
  return [...varuint(b.length), ...b];
}
