# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub security advisories on the repository rather than in public issues.

## Threat model

`nostr-pq-shadow` prepares a Nostr identity for a future in which secp256k1 can be broken. Its guarantees are bounded:

- **The commitment must predate Q-Day.** Nostr public keys are always public, so after Q-Day anyone can forge Schnorr signatures for any npub, including a commitment to their own shadow key. A commitment only counts if an OpenTimestamps proof anchors it in a Bitcoin block before Q-Day.
- **OTS proofs are verified by the caller.** This library parses proof headers and checks that they commit to the right event id. It does not walk the proof tree or check Bitcoin headers. `verifyCommitmentTimestamp` requires a caller-supplied verifier that does both against headers the caller trusts.
- **No network calls.** The library never contacts relays, calendars or Bitcoin nodes.

## Secret handling

- Secrets (Nostr secret keys, shadow secret keys, shadow seeds) are accepted only as `Uint8Array`.
- The library never logs, stores, serialises or mutates caller secrets, and never returns them inside events or errors.
- `zeroize()` and `destroyShadowKey()` overwrite buffers in place. In JavaScript this is best effort: engines and dependencies may hold transient copies.
- Shadow signing uses randomised (hedged) SLH-DSA signing from `@noble/post-quantum`.

## Audited stack

Runtime dependencies are `@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, pinned to exact versions. The library does not depend on `nostr-tools`.
