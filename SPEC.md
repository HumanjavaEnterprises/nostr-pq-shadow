# NIP-XX: Post-Quantum Shadow Keys (draft, wire format v2)

`draft` `optional`

Status: **provisional draft**. Event kinds `1340`, `1341` and `1342` are placeholders from the regular-event range. They were not claimed in the kind registry when checked on 2026-12-14, but they are not assigned and will change if this proposal is submitted upstream. Wire format v2 is not compatible with v1 (nostr-pq-shadow 0.1.0).

## Motivation

Nostr identities are secp256k1 x-only public keys, and every event publishes its author's public key. A cryptographically relevant quantum computer ("Q-Day") could derive the secret key of any Nostr identity from that public key. Unlike Bitcoin addresses, there is no hidden-pubkey state to fall back on: **every npub is already exposed**.

This NIP lets an identity holder, before Q-Day, bind their npub to a hash-based post-quantum key (the "shadow key") and anchor that binding in time. After Q-Day the shadow key, and only the shadow key, can authorise moving the identity to a new key.

## Algorithm

Shadow keys are SLH-DSA (FIPS 205). The only parameter set enabled in v2 is `slh-dsa-sha2-128s`: 32-byte public key, 64-byte secret key, 7,856-byte signature.

Why 128s rather than 128f (17,088-byte signatures):

- Shadow keys sign rarely (commit, rotate, revoke), so slower signing costs little.
- Events travel through relays, and some relays reject events over roughly 12 KB. A 128s commitment is about 11 KB; a 128f one is about 23 KB.
- It matches the parameter choice in related proposals.

Algorithm names follow the `slh-dsa-sha2-128s` style. Verifiers MUST reject names they do not support with "unsupported algorithm". `slh-dsa-sha2-128f` is a known name but is not accepted by v2 verifiers.

## Signing

All shadow signatures use FIPS 205 pure-mode signing with a per-purpose context string (UTF-8):

| Purpose | Context |
| --- | --- |
| commit | `nostr-pq-shadow/v2/commit` |
| rotate | `nostr-pq-shadow/v2/rotate` |
| revoke | `nostr-pq-shadow/v2/revoke` |

Each message also begins with the same string followed by `0x00`, as defence in depth. A signature made for one purpose never verifies for another, and v1 signatures never verify under v2.

This implementation signs deterministically (FIPS 205 deterministic variant, no extra randomness). This gives reproducible test vectors; the trade-off against hedged signing is discussed under security considerations.

## Binding messages

`u64be` is an 8-byte big-endian unsigned integer. `alg` is the algorithm name as UTF-8 with a 1-byte length prefix.

```
commit: "nostr-pq-shadow/v2/commit" || 0x00 || len(alg)[1] || alg || nostr_pubkey[32] || shadow_pubkey[32]
rotate: "nostr-pq-shadow/v2/rotate" || 0x00 || old_pubkey[32] || new_pubkey[32] || shadow_pubkey[32]
        || commitment_id[32] || prev[32] || u64be(created_at)
revoke: "nostr-pq-shadow/v2/revoke" || 0x00 || old_shadow_pubkey[32] || commitment_id[32] || replacement_id[32]
```

Binding `alg` into the commit message prevents an algorithm-substitution attack in which the tag is changed to a different parameter set. Rotations and revocations use the algorithm of the commitment they reference.

## Event formats

### Kind 1340: shadow commitment

```json
{
  "kind": 1340,
  "pubkey": "<nostr pubkey hex>",
  "content": "<informational text, ignored by verifiers>",
  "tags": [
    ["shadow", "<shadow pubkey hex, 64 chars>", "slh-dsa-sha2-128s"],
    ["shadow-sig", "<base64 SLH-DSA signature over the commit message>"]
  ]
}
```

The event's Schnorr signature (by the nsec) covers the tags, so the Nostr key signs the binding. The `shadow-sig` proves possession of the shadow key and signs the same binding. The full 32-byte shadow key is published; there is no hash-only form. A `shadow-hash` tag from v1, if present, is ignored.

### Kind 1040: OpenTimestamps attestation (NIP-03)

A standard NIP-03 event with `["e", <target id>, <relay?>]`, `["k", "<target kind>"]` and the base64 OTS proof as `content`. Without a `v` tag, the timestamped digest is the target event id. With `["v", "2"]`, the digest is `sha256(id_bytes || sig_bytes)`, which also commits to the target's signature. Any other `v` value is rejected.

The 1040 event's own id and Schnorr signature are never checked and never trusted. Validity comes only from the OTS proof.

### Kind 1341: shadow-authorised rotation

```json
{
  "kind": 1341,
  "pubkey": "<NEW nostr pubkey hex>",
  "created_at": 1234567890,
  "tags": [
    ["p", "<old nostr pubkey hex>"],
    ["e", "<commitment event id>"],
    ["prev", "<previous rotation id, or 64 zeros for the first rotation>"],
    ["shadow", "<shadow pubkey hex>"],
    ["shadow-sig", "<base64 SLH-DSA signature over the rotate message>"]
  ],
  "content": ""
}
```

The rotation is Schnorr-signed by the new key, proving it is held. The old key does not sign: after Q-Day its signature carries no weight. `created_at` is signed so it cannot be altered, but it is display only and MUST NOT be used for ordering.

### Kind 1342: shadow key revocation

```json
{
  "kind": 1342,
  "pubkey": "<nostr pubkey hex that made the commitment>",
  "tags": [
    ["e", "<revoked commitment id>"],
    ["shadow", "<revoked shadow pubkey hex>"],
    ["replacement", "<replacement commitment id>"],
    ["shadow-sig", "<base64 SLH-DSA signature over the revoke message>"]
  ],
  "content": ""
}
```

`replacement` is optional; when absent the message uses 32 zero bytes. A revocation is signed by both the nsec (as event author) and the old shadow key, and has effect only if anchored before Q-Day.

## Verification rules

A **commitment** is valid when: the event id and Schnorr signature are valid; `kind` is 1340; there is exactly one `shadow` and one `shadow-sig` tag; the algorithm is supported; and `shadow-sig` is a canonical base64 signature that verifies over the commit message for the event's `pubkey` and the tag's `alg`.

A **timestamp** is valid when a kind 1040 attestation references the event, the OTS proof's file digest equals the expected digest (v1 or v2), and the proof is fully verified to a Bitcoin block the verifier trusts. Q-Day is a block height `qDayHeight`. The anchor height MUST be strictly below `qDayHeight`, and the anchor MUST have at least `minDepth` confirmations (default 6, counting the anchor block). Block time is display only, since miners can skew it.

An OTS verifier reports one of four outcomes:

- **anchored**: fully verified to a Bitcoin block, at the least such height.
- **pending**: the proof has no recognised Bitcoin attestation (only calendar or unknown-notary attestations). It anchors nothing. An attacker can always produce such a proof, so it MUST NOT block anyone else's standing.
- **unchecked**: the proof carries a Bitcoin attestation that the verifier cannot check right now (no header for that height, offline). This is "unknown", never "no timestamp". The verifier SHOULD report the least height such an attestation names. If an unchecked Bitcoin attestation names a height below the least verified one, the verifier MUST report unchecked, not anchored, since the lower one could be the true anchor.
- **invalid**: malformed, or does not lead to a trusted block.

An unchecked proof whose claimed height is at or above `qDayHeight` cannot count even if genuine and is treated as after Q-Day.

### Verifier bounds and header trust

A verifier walks the proof itself and SHOULD apply these limits: proof at most 32 KiB, tree depth at most 256, at most 4096 nodes, intermediate messages at most 4096 bytes, and only the `sha256`, `append` and `prepend` operations. Weaker hashes (SHA-1, RIPEMD-160) and other operations are rejected, since a weak hash caps the strength of the whole proof. Trailing bytes are invalid.

The verifier compares the walked value with the merkle root of a block header it trusts. Headers SHOULD be validated, not taken on a single server's word: from a pinned checkpoint, check previous-hash links, proof of work and difficulty retargets, and follow the most-work chain. Where a client must use an external source, it SHOULD cross-check at least two independent sources and refuse to answer from a stale view. A header source that is merely trusted, not validated, SHOULD NOT be used for standing decisions.

A **rotation** is valid when: its id and Schnorr signature are valid; `kind` is 1341; it has exactly one each of `p`, `e`, `prev`, `shadow`, `shadow-sig`; `p` equals the commitment's pubkey; `e` equals the commitment id; `shadow` equals the committed shadow key; the new pubkey differs from the old; and `shadow-sig` verifies over the rotate message.

A **revocation** is valid when its author equals the commitment's pubkey, `e` and `shadow` match the commitment, and `shadow-sig` verifies over the revoke message.

## Standing

When several commitments exist for one npub, a verifier resolves **standing** as follows. Nothing is decided from `created_at`.

1. Only commitments with a valid timestamp (anchored below `qDayHeight`, at least `minDepth` deep) count. Without an agreed `qDayHeight`, nothing has standing.
2. Commitments to the same shadow key are one candidate, at their earliest height.
3. Shadow keys revoked by a valid revocation that is itself timestamped below `qDayHeight` are removed. A replacement commitment competes under its own anchor.
4. The earliest height wins. Two distinct shadow keys at that height are **tied**: no winner.
5. If a commitment to another shadow key is unchecked, at an unknown height or at or below the winning height, or any revocation is unchecked, the result is **conflicts-unknown**. An unchecked proof for the winning shadow key itself, and a pending proof, do not block.
6. More than 256 candidates yields **conflicts-unknown**.

A lost shadow key cannot be replaced with the nsec alone: a new commitment never outranks an older anchored one. The recovery path is to migrate to a new npub before Q-Day.

## Rotation chains and equivocation

Each rotation is tied to a commitment of the key it rotates away from. After rotating, the new key must make its own commitment with a new shadow key before it can rotate again. After Q-Day, chains therefore extend only through shadow keys committed before Q-Day.

`prev` is all zeros for the first rotation from a commitment, and otherwise the id of the previous rotation in the chain. A chain verifier takes the same Q-Day policy as standing (`qDayHeight`, `minDepth`, OTS verifier) and:

- follows `prev` links from the root commitment;
- requires every commitment that authorises a later link to have a valid timestamp below `qDayHeight`; an unchecked one is "unknown" and the chain is rejected;
- requires `created_at` to strictly increase from each link to the next (a consistency check, not an ordering rule);
- picks each later key's commitment by the standing rule above (earliest anchor before Q-Day at full depth). Supplied commitments that are not anchored before Q-Day are ignored, so a commitment forged after Q-Day cannot block a chain; a tie is an ambiguous commitment and an unchecked competitor is unknown;
- fails closed on any gap, fork, ambiguous commitment, unused rotation, unused commitment or depth above its limit (16 in this implementation): the result is invalid, never partial.

The root commitment's standing is resolved separately (see Standing).

If two valid rotations are signed by the same shadow key for the same commitment and the same `prev` but name different new keys, both are invalid (**equivocation**). The result does not depend on the order in which events are seen. A verifier caps candidate sets at 256 and reports **conflicts-unknown** above that.

## Q-Day convention

Q-Day is a social and client-level setting expressed as a Bitcoin block height, not something this NIP can detect. After Q-Day, a client following this NIP:

- MUST treat Schnorr signatures from an npub as insufficient to change that identity's key, profile ownership or follow graph on its own.
- MUST honour a valid rotation only if its commitment has standing.
- MUST NOT honour equivocating rotations.

Before Q-Day, the old key continues to work normally. A holder may also rotate voluntarily using the same event.

## Seed backup

The shadow key is rebuilt from a 32-byte root of independent random entropy. The root MUST NOT be derived from the nsec: at Q-Day an attacker recovers the nsec from the npub and would then also derive the shadow key.

```
keygen_seed = HKDF-SHA256(ikm = root, salt = "nostr-pq-shadow/seed/v2/" || alg, info = "", L = 48)
```

The root is exported as bech32 (BIP-173) with HRP `pqshadowsec`, mirroring nsec encoding. Decoders MUST reject mixed or upper case, wrong HRP, bad checksums and non-zero padding bits.

## Security considerations

- **Nostr pubkeys are always public.** An attacker with a quantum computer can forge any Schnorr signature for any npub, including a commitment to the attacker's own shadow key or a revocation. The only defence is time: the honest events must be anchored in Bitcoin before Q-Day.
- **Relay availability and size.** Commitments, revocations and attestations must remain retrievable. Publish to several relays, since some reject larger events. Holders should keep their own copies of every event, the OTS proofs and the shadow root.
- **Shadow secret custody.** The shadow root is the identity's only post-Q-Day authority. Keep it offline and separate from the nsec.
- **Deterministic signing.** Deterministic SLH-DSA signing is chosen for reproducibility and test vectors. Hedged signing adds randomness that helps against some fault and side-channel attacks on the signing device. Signing happens rarely and offline, which limits that exposure.
- **Algorithm agility.** Verifiers MUST reject unknown algorithms and MUST check the algorithm bound into the commit message.

## Related proposals

This draft overlaps with several open Nostr proposals on post-quantum identity and timestamping, including nostr-protocol/nips pull requests #2575, #2566, #2567, #2434, #2185 and #2569. It aims to stay compatible in naming (`alg` strings, the NIP-03 `v` tag) but is a separate draft.

The model of an SLH-DSA shadow key, a dual-signed binding and a Bitcoin timestamp comes from [Q-Proof](https://github.com/timechainimmortality/q-proof) (MIT). Q-Proof targets Bitcoin keys; this draft targets Nostr identities. The two are not interoperable.
