# nostr-pq-shadow

Post-quantum "shadow keys" for Nostr identities.

A Nostr identity is a secp256k1 key, and its public key is public by design. A large enough quantum computer could recover the secret key from it. This library lets an identity holder prepare for that day now:

1. Generate an **SLH-DSA-SHA2-128f** (FIPS 205) shadow keypair and keep it offline.
2. Publish a **commitment event** in which the Nostr key and the shadow key both sign the same domain-separated binding (`npub -> shadow public key`).
3. Timestamp the commitment in Bitcoin with **NIP-03 OpenTimestamps**, so anyone can later prove it existed before Q-Day.
4. After Q-Day, use the shadow key to sign a **rotation event** that authorises a new npub. Clients that follow the convention honour the rotation and stop trusting Schnorr signatures from the old key alone.

The design is inspired by [Q-Proof](https://github.com/timechainimmortality/q-proof) (MIT), which binds an SLH-DSA shadow key to a Bitcoin key and timestamps the binding in Bitcoin.

> Status: **draft**. Event kinds 1340 and 1341 are provisional and may change. See [SPEC.md](./SPEC.md).

## Install

```bash
npm install nostr-pq-shadow
```

Node >= 22.12, ESM and CommonJS, plus a browser IIFE bundle (`NostrPqShadow`). Runtime dependencies are `@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, pinned exact.

## Usage

```ts
import {
  generateShadowKey,
  createCommitment,
  verifyCommitment,
  otsDigest,
  buildOtsAttestation,
  verifyCommitmentTimestamp,
  createRotation,
  verifyRotation,
  destroyShadowKey,
} from 'nostr-pq-shadow';

// 1. Shadow key (store the 64-byte secret offline; or derive from a 48-byte seed you back up)
const shadow = generateShadowKey();

// 2. Commitment, signed by both keys (about 23 KB on the wire)
const commitment = createCommitment({ nostrSecretKey: nsecBytes, shadowSecretKey: shadow.secretKey });
verifyCommitment(commitment); // { ok: true, value: { pubkey, shadowPubkey, ... } }

// 3. Timestamp: stamp otsDigest(commitment) with any OpenTimestamps client, then
const unsignedAttestation = buildOtsAttestation({ target: commitment, otsProof, pubkey });
// sign and publish as a NIP-03 kind 1040 event

// Later, anyone can check it predates Q-Day with their own OTS + Bitcoin header verifier:
await verifyCommitmentTimestamp({ commitment, attestation, verifier: myOtsVerifier, qDay });

// 4. After Q-Day: the shadow key authorises a new identity
const rotation = createRotation({ commitment, shadowSecretKey: shadow.secretKey, newNostrSecretKey: newNsecBytes });
verifyRotation(rotation, commitment); // { ok: true, value: { oldPubkey, newPubkey, ... } }

destroyShadowKey(shadow); // zeroise
```

## API

| Function | Purpose |
| --- | --- |
| `generateShadowKey(seed?)` | SLH-DSA-SHA2-128f keypair; optional 48-byte seed for deterministic recovery |
| `shadowPublicKeyFromSecret(sk)` | Public key embedded in a shadow secret key |
| `destroyShadowKey(kp)`, `zeroize(...bufs)` | Best-effort wiping of secret buffers |
| `commitmentMessage(pk, shadowPk)`, `rotationMessage(old, new, shadowPk, commitId)` | Domain-separated binding bytes |
| `shadowSign(msg, sk)`, `verifyShadowSignature(sig, msg, pk)` | SLH-DSA with the library's FIPS 205 context string |
| `createCommitment(opts)`, `buildCommitmentEvent(...)`, `verifyCommitment(event)` | Kind 1340 commitment |
| `createRotation(opts)`, `verifyRotation(rotation, commitment)` | Kind 1341 shadow-authorised rotation |
| `otsDigest(event)`, `parseOtsProofHeader(bytes)` | NIP-03 digest and OTS header parsing |
| `buildOtsAttestation(params)`, `parseOtsAttestation(event)` | Kind 1040 attestation events |
| `verifyCommitmentTimestamp({ commitment, attestation, verifier, qDay })` | Pre-Q-Day check with a caller-supplied OTS verifier |
| `signEvent`, `verifyEventSignature`, `getEventHash`, `getPublicKeyHex` | Minimal NIP-01 helpers |

All `verify*` functions return `{ ok: true, value } | { ok: false, reason }` and never throw. Secrets are accepted only as `Uint8Array`, are never retained, logged or mutated by the library, and the library makes no network calls.

## Scripts

```bash
npm run build   # ESM + CJS + browser bundle
npm test        # vitest
npm run lint
```

## License

MIT
