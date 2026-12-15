# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub security advisories on the repository rather than in public issues.

## Threat model

`nostr-pq-shadow` prepares a Nostr identity for a future in which secp256k1 can be broken. Its guarantees are bounded:

- **Events must predate Q-Day.** Nostr public keys are always public, so after Q-Day anyone can forge Schnorr signatures for any npub, including a commitment to their own shadow key or a revocation. A commitment or revocation only counts if an OpenTimestamps proof anchors it in a Bitcoin block strictly below the agreed Q-Day height, with enough confirmations.
- **Heights, not times.** Q-Day is a block height. Block header times can be skewed by miners and are display only.
- **OTS proofs are verified by the caller.** This library parses proof headers and checks that they commit to the right digest. It does not walk the proof tree or check Bitcoin headers. A caller-supplied verifier does both against headers the caller trusts. A proof the verifier could not check is reported as unknown, never as absent.
- **Attestation signatures are not trusted.** The kind 1040 event's own signature is never checked; only the proof matters.
- **Standing is earliest-anchor-wins.** Ties, unverifiable competitors and over-large candidate sets give no winner rather than a guess. `created_at` is never used for ordering.
- **Lost shadow key.** A lost shadow key cannot be replaced using the nsec alone. Migrate to a new npub before Q-Day.
- **No network calls.** The library never contacts relays, calendars or Bitcoin nodes.

## Secret handling

- The shadow root is 32 bytes of independent random entropy. It is never derived from the nsec, because at Q-Day the nsec is recoverable from the npub.
- Secrets (Nostr secret keys, shadow roots, seeds and secret keys) are accepted only as `Uint8Array`.
- The library never logs, stores, serialises or mutates caller secrets, and never returns them inside events or errors. `encodeShadowRoot` returns a backup string only when called explicitly.
- `zeroize()` and `destroyShadowKey()` overwrite buffers in place. In JavaScript this is best effort: engines and dependencies may hold transient copies.
- Shadow signing is deterministic (FIPS 205 deterministic variant). This is chosen for reproducibility and test vectors over the extra fault and side-channel resistance of hedged signing. Sign on a trusted, offline device.

## Audited stack

Runtime dependencies are `@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, pinned to exact versions. The library does not depend on `nostr-tools`.
