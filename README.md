# nostr-pq-shadow

Post-quantum "shadow keys" for Nostr identities.

A Nostr identity is a secp256k1 key, and its public key is public by design. A large enough quantum computer could recover the secret key from it. This library lets an identity holder prepare for that day now:

1. Generate an **SLH-DSA-SHA2-128s** (FIPS 205) shadow key from 32 bytes of independent entropy, back up that root, and keep it offline.
2. Publish a **commitment event** in which the Nostr key and the shadow key both sign the same domain-separated binding (`npub -> shadow public key`, plus the algorithm name).
3. Timestamp the commitment in Bitcoin with **NIP-03 OpenTimestamps**, so anyone can later prove it was anchored before Q-Day (a block height).
4. After Q-Day, use the shadow key to sign a **rotation event** that authorises a new npub. Clients that follow the convention honour the rotation and stop trusting Schnorr signatures from the old key alone.

Before Q-Day a shadow key can also be **revoked** (and optionally replaced) by an event signed with both keys.

The design is inspired by [Q-Proof](https://github.com/timechainimmortality/q-proof) (MIT), which binds an SLH-DSA shadow key to a Bitcoin key and timestamps the binding in Bitcoin. The two are not interoperable.

> Status: **draft**. Event kinds 1340, 1341 and 1342 are provisional and may change. Wire format v2 (0.2.0) is not compatible with 0.1.0. See [SPEC.md](./SPEC.md).

## Install

```bash
npm install nostr-pq-shadow
```

Node >= 22.12, ESM and CommonJS, plus a browser IIFE bundle (`NostrPqShadow`). Runtime dependencies are `@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, pinned exact.

## Usage

```ts
import {
  generateShadowKey,
  encodeShadowRoot,
  createCommitment,
  otsDigest,
  buildOtsAttestation,
  resolveStanding,
  createRotation,
  verifyRotation,
  destroyShadowKey,
} from 'nostr-pq-shadow';

// 1. Shadow key from independent entropy. Back up the root (pqshadowsec1...) offline.
const { root, keypair } = generateShadowKey();
const backup = encodeShadowRoot(root);

// 2. Commitment, signed by both keys (about 11 KB on the wire)
const commitment = createCommitment({ nostrSecretKey: nsecBytes, shadowSecretKey: keypair.secretKey });

// 3. Timestamp: stamp otsDigest(commitment) with any OpenTimestamps client, then
const unsignedAttestation = buildOtsAttestation({ target: commitment, otsProof, pubkey });
// sign and publish as a NIP-03 kind 1040 event

// After Q-Day, anyone resolves which commitment speaks for the npub, with their own
// OTS + Bitcoin header verifier and an agreed Q-Day block height:
const standing = await resolveStanding({
  pubkey,
  candidates: [{ commitment, attestation }],
  verifier: myOtsVerifier,
  qDayHeight,
  tipHeight,
});

// 4. The shadow key authorises a new identity
const rotation = createRotation({ commitment, shadowSecretKey: keypair.secretKey, newNostrSecretKey: newNsecBytes });
verifyRotation(rotation, commitment); // { ok: true, value: { oldPubkey, newPubkey, prev, ... } }

destroyShadowKey({ root, keypair }); // zeroise
```

## API

| Function | Purpose |
| --- | --- |
| `generateShadowKey()` | Random 32-byte root plus the SLH-DSA-SHA2-128s keypair derived from it |
| `shadowKeyFromRoot(root)`, `deriveShadowSeed(root)`, `shadowKeyFromSeed(seed)` | Deterministic rebuild from a backup root (HKDF-SHA256) or a raw 48-byte seed |
| `encodeShadowRoot(root)`, `decodeShadowRoot(str)` | Strict bech32 `pqshadowsec1...` backup encoding |
| `shadowPublicKeyFromSecret(sk)` | Public key embedded in a shadow secret key |
| `destroyShadowKey(k)`, `zeroize(...bufs)` | Best-effort wiping of secret buffers |
| `shadowContext(purpose)`, `getShadowAlgorithm(name)` | Per-purpose FIPS 205 context; algorithm registry lookup |
| `commitmentMessage`, `rotationMessage`, `revocationMessage` | Domain-separated binding bytes |
| `shadowSign(purpose, msg, sk)`, `verifyShadowSignature(purpose, sig, msg, pk)` | Deterministic SLH-DSA with the purpose's context |
| `createCommitment`, `buildCommitmentEvent`, `verifyCommitment` | Kind 1340 commitment |
| `createRotation`, `verifyRotation` | Kind 1341 shadow-authorised rotation |
| `resolveRotations({ commitment, candidates, prev? })` | Equivocation-aware, order-independent rotation resolution |
| `verifyRotationChain({ commitment, rotations, commitments?, verifier, qDayHeight, tipHeight, minDepth?, maxDepth? })` | Async, fail-closed chain verification; later commitments (`{ commitment, attestation }`) must be anchored before Q-Day |
| `createRevocation`, `verifyRevocation` | Kind 1342 pre-Q-Day revocation, optional replacement |
| `resolveStanding(params)` | Which commitment has standing: `standing`, `tied`, `conflicts-unknown`, `none` or `revoked` |
| `otsDigest(event, { version? })`, `parseOtsProofHeader(bytes)` | NIP-03 digest (v1 id, or v2 `sha256(id || sig)`) and OTS header parsing |
| `buildOtsAttestation(params)`, `parseOtsAttestation(event)` | Kind 1040 attestation events |
| `verifyCommitmentTimestamp({ commitment, attestation, verifier, qDayHeight, tipHeight, minDepth? })` | Height-based pre-Q-Day check with a caller-supplied OTS verifier |
| `signEvent`, `verifyEventSignature`, `getEventHash`, `getPublicKeyHex` | Minimal NIP-01 helpers |

All `verify*` functions return a result object and never throw. Timestamp checks distinguish `invalid`, `pending`, `unknown` (could not be checked), `shallow` and `after-q-day`. Secrets are accepted only as `Uint8Array`, are never retained, logged or mutated by the library, and the library makes no network calls.

## Relays

A commitment is about 11 KB and a rotation about 11 KB. Some relays limit event size, so publish to several relays and keep your own copies of every event and OTS proof.

## Scripts

```bash
npm run build   # ESM + CJS + browser bundle
npm test        # vitest
npm run lint
```

## License

MIT
