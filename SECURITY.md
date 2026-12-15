# Security Policy

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

Use GitHub's private reporting: https://github.com/HumanjavaEnterprises/nostr-pq-shadow/security/advisories/new

Please include what is affected, how to reproduce it, and the version you used.

## What to expect

- We acknowledge reports within **3 business days**.
- We give an initial assessment within **7 business days**.
- We agree a disclosure timeline with you before anything is made public, and credit you
  if you wish once a fix is released.

## Supported versions

Security fixes go into the latest published version on npm. Please update before
reporting.

| Version | Supported |
|---|---|
| 0.3.x | Yes |
| Older | No, please update |

## Threat model

`nostr-pq-shadow` prepares a Nostr identity for a future in which secp256k1 can be broken. Its guarantees are bounded:

- **Events must predate Q-Day.** Nostr public keys are always public, so after Q-Day anyone can forge Schnorr signatures for any npub, including a commitment to their own shadow key or a revocation. A commitment or revocation only counts if an OpenTimestamps proof anchors it in a Bitcoin block strictly below the agreed Q-Day height, with enough confirmations.
- **Heights, not times.** Q-Day is a block height. Block header times can be skewed by miners and are display only.
- **OTS proofs are verified by the caller.** This library parses proof headers and checks that they commit to the right digest. It does not walk the proof tree or check Bitcoin headers. A caller-supplied verifier does both against headers the caller trusts (see SPEC.md for walker bounds and header validation). A Bitcoin attestation the verifier could not check is reported as unknown, never as absent. A proof with no recognised Bitcoin attestation is pending and never blocks anyone.
- **Chains are checked under the same policy.** `verifyRotationChain` requires every commitment that authorises a later link to be anchored before Q-Day.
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

## Guidance for apps that store a shadow key

- **Device only.** Store the shadow root in the platform keystore with a device-only accessibility class (for example iOS `WhenUnlockedThisDeviceOnly`, Android Keystore wrapping). Never sync it.
- **Excluded from backup.** Exclude the key and its store from cloud backup and device transfer. The holder's backup is the `pqshadowsec` string, written down and kept offline.
- **Unreadable means unsure.** A locked device, keystore error or failed decrypt is not "no key". Read the store as works, unusable or unsure, and never create or overwrite a key on unsure.
- **Never overwrite a working key.** Replace only a key that is definitively unusable, and keep a copy of the old one until the new one is confirmed.
- **Refuse a mismatched restore.** When restoring from a backup root, derive the shadow public key and refuse the restore if it does not match the shadow key in the commitments the app already holds for that npub.
- **Evidence, not authority.** Backups may carry events and OTS proofs. They must not carry policy such as the Q-Day height or header data; re-verify restored evidence before use.

## Audited stack

Runtime dependencies are `@noble/post-quantum`, `@noble/curves` and `@noble/hashes`, pinned to exact versions. The library does not depend on `nostr-tools`.
