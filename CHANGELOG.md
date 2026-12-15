# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Versions before the first npm release were never published; the version number tracks the wire format.

## [0.3.0] - 2026-12-15

- Minimum Node.js is now 24.24.0 (Node security release 2026-12-07); tests run on Node 24.

## [0.2.0] - 2026-12-15

Wire format v2. Not compatible with 0.1.0 events.

### Packaging
- Exports map: `import` and `require` conditions each with their own types, a `./browser` subpath for the IIFE bundle, and no `browser`, `worker` or `workerd` conditions (the `browser` condition pointed bundlers at a file with no exports). `main` points at the CommonJS build.
- Sourcemaps are no longer built or shipped. `CHANGELOG.md` is included in the package.
- `check:pkg` script (publint, are-the-types-wrong, `npm pack --dry-run`) runs before publishing.
- README usage is executed by the test suite.

### Changed
- Shadow keys are now SLH-DSA-SHA2-128s (7,856-byte signatures; commitments about 11 KB). 128f is a known but disabled algorithm name.
- Per-purpose FIPS 205 contexts `nostr-pq-shadow/v2/{commit,rotate,revoke}`, with the same string as message prefix. `SHADOW_CONTEXT` is replaced by `shadowContext(purpose)`.
- `shadowSign` and `verifyShadowSignature` take a purpose as first argument and sign deterministically.
- The algorithm name is bound into the signed commit message; verifiers reject unknown names.
- Commitments no longer carry a `shadow-hash` tag; a legacy one is ignored.
- Rotation message adds `prev` and `created_at`; rotation events add a `prev` tag.
- `generateShadowKey()` takes no arguments and returns `{ root, keypair }`. The keygen seed is `HKDF-SHA256(root, "nostr-pq-shadow/seed/v2/<alg>")`.
- Q-Day checks use block height (`qDayHeight`, `tipHeight`, `minDepth`); block time is display only.
- `OtsProofVerifier` returns `anchored`, `pending`, `unchecked` or `invalid`; `verifyCommitmentTimestamp` reports `unknown` for unchecked proofs. `pending` covers any proof with no recognised Bitcoin attestation (calendar or unknown notary only) and never blocks standing. `unchecked` may carry the least claimed `blockHeight`; an unchecked competitor above the winning height, at or after Q-Day, or for the winning shadow key does not block standing.
- `verifyRotationChain` is async and takes the Q-Day policy (`verifier`, `qDayHeight`, `tipHeight`, `minDepth`). `commitments` entries are `{ commitment, attestation }`; each one that authorises a later link must be anchored before Q-Day. `created_at` must strictly increase along the chain, and unused commitments fail closed. Each later key's commitment is chosen by the standing rule; supplied commitments not anchored before Q-Day are ignored, so a forged one cannot block a chain.

### Added
- `verifyRotationChain` with fail-closed gap, fork and depth handling.
- `resolveRotations` with order-independent equivocation detection.
- Provisional kind 1342 revocation (`createRevocation`, `verifyRevocation`) signed by the nsec and the old shadow key, with optional replacement.
- `resolveStanding`: earliest anchored commitment wins, with `tied`, `conflicts-unknown`, `none` and `revoked` outcomes.
- NIP-03 `["v", "2"]` digests (`sha256(id || sig)`) via `otsDigest(event, { version: 2 })`.
- `shadowKeyFromRoot`, `shadowKeyFromSeed`, `deriveShadowSeed`, and bech32 `pqshadowsec` backup (`encodeShadowRoot`, `decodeShadowRoot`).
- Test-only OTS reference walker and a hand-built proof fixture, with depth, node and message-size bounds.
- SPEC guidance on verifier bounds and header trust; SECURITY guidance on storing shadow keys in apps.
- SPEC sections on standing, chains, revocation, seed backup, relay size and related proposals.

## [0.1.0] - not published

### Added
- SLH-DSA-SHA2-128f shadow key generation (random or 48-byte seed) and zeroisation helpers.
- Domain-separated commit and rotate binding messages with FIPS 205 context `nostr-pq-shadow/v1`.
- Provisional kind 1340 shadow commitment: dual-signed by the Nostr key and the shadow key.
- Provisional kind 1341 shadow-authorised rotation to a new npub.
- NIP-03 helpers: digest, OTS header parsing, kind 1040 attestation build/parse, and pre-Q-Day verification with a caller-supplied OTS verifier.
- Minimal NIP-01 hashing, signing and verification on `@noble/curves`.
- Draft NIP text in SPEC.md.
