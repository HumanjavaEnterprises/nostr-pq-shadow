# Changelog

## [0.1.0] - Unreleased

### Added
- SLH-DSA-SHA2-128f shadow key generation (random or 48-byte seed) and zeroisation helpers.
- Domain-separated commit and rotate binding messages with FIPS 205 context `nostr-pq-shadow/v1`.
- Provisional kind 1340 shadow commitment: dual-signed by the Nostr key and the shadow key.
- Provisional kind 1341 shadow-authorised rotation to a new npub.
- NIP-03 helpers: digest, OTS header parsing, kind 1040 attestation build/parse, and pre-Q-Day verification with a caller-supplied OTS verifier.
- Minimal NIP-01 hashing, signing and verification on `@noble/curves`.
- Draft NIP text in SPEC.md.
