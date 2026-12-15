# NIP-XX: Post-Quantum Shadow Keys (draft)

`draft` `optional`

Status: **provisional draft**. Event kinds `1340` and `1341` are placeholders chosen from the regular-event range and are not assigned. They will change if this proposal is submitted upstream.

## Motivation

Nostr identities are secp256k1 x-only public keys, and every event publishes its author's public key. A cryptographically relevant quantum computer ("Q-Day") could derive the secret key of any Nostr identity from that public key. Unlike Bitcoin addresses, there is no hidden-pubkey state to fall back on: **every npub is already exposed**.

This NIP lets an identity holder, before Q-Day, bind their npub to a hash-based post-quantum key (the "shadow key") and anchor that binding in time. After Q-Day the shadow key, and only the shadow key, can authorise moving the identity to a new key. The approach follows Q-Proof's model for Bitcoin (an SLH-DSA shadow key, a dual-signed binding, a Bitcoin timestamp).

SLH-DSA (FIPS 205) is chosen because its security rests only on hash functions. The `SHA2-128f` parameter set gives a 32-byte public key and a 17,088-byte signature.

## Binding messages

All shadow signatures use FIPS 205 pure-mode signing with context string `nostr-pq-shadow/v1` (UTF-8). Messages are:

```
commit:  "nostr-pq-shadow/v1/commit" || 0x00 || nostr_pubkey[32] || shadow_pubkey[32]
rotate:  "nostr-pq-shadow/v1/rotate" || 0x00 || old_pubkey[32] || new_pubkey[32] || shadow_pubkey[32] || commitment_id[32]
```

Each purpose has its own domain string, so a signature for one purpose never verifies as another, and the FIPS 205 context prevents reuse of the shadow key's signatures in other protocols.

## Event formats

### Kind 1340: shadow commitment

```json
{
  "kind": 1340,
  "pubkey": "<nostr pubkey hex>",
  "content": "<informational text, ignored by verifiers>",
  "tags": [
    ["shadow", "<shadow pubkey hex, 64 chars>", "slh-dsa-sha2-128f"],
    ["shadow-hash", "<sha256(shadow pubkey) hex>"],
    ["shadow-sig", "<base64 SLH-DSA signature over the commit message>"]
  ]
}
```

The event's Schnorr signature (by the nsec) covers the tags, so the Nostr key signs the binding. The `shadow-sig` proves possession of the shadow key and signs the same binding. The `shadow-hash` tag allows indexing and lets a future variant commit to a hash only. Serialized size is about 23 KB; implementations SHOULD keep these events under 64 KB.

### Kind 1040: OpenTimestamps attestation (NIP-03)

A standard NIP-03 event with `["e", <commitment id>, <relay?>]`, `["k", "1340"]` and the base64 OTS proof as `content`. The timestamped digest is the commitment event id. Any key may publish the attestation; its validity comes from the OTS proof, not its author.

### Kind 1341: shadow-authorised rotation

```json
{
  "kind": 1341,
  "pubkey": "<NEW nostr pubkey hex>",
  "tags": [
    ["p", "<old nostr pubkey hex>"],
    ["e", "<commitment event id>"],
    ["shadow", "<shadow pubkey hex>"],
    ["shadow-sig", "<base64 SLH-DSA signature over the rotate message>"]
  ],
  "content": ""
}
```

The rotation is Schnorr-signed by the new key, proving it is held. The old key does not sign: after Q-Day its signature carries no weight.

## Verification rules

A commitment is valid when: the event id and Schnorr signature are valid; `kind` is 1340; there is exactly one each of `shadow`, `shadow-hash`, `shadow-sig`; the algorithm is `slh-dsa-sha2-128f`; `shadow-hash` equals `sha256(shadow pubkey)`; and `shadow-sig` is a canonical base64 SLH-DSA signature that verifies over the commit message for the event's `pubkey`.

A commitment is **pre-Q-Day** when a kind 1040 attestation references it, the OTS proof's file digest equals the commitment id, and the proof is fully verified to a Bitcoin block whose header time is strictly before the agreed Q-Day time. Verifiers MUST validate the proof against Bitcoin headers they trust.

A rotation is valid when: its id and Schnorr signature are valid; `kind` is 1341; it has exactly one each of `p`, `e`, `shadow`, `shadow-sig`; `p` equals the commitment's pubkey; `e` equals the commitment id; `shadow` equals the committed shadow key; the new pubkey differs from the old; and `shadow-sig` verifies over the rotate message.

## Q-Day convention

Q-Day is a social and client-level setting expressed as a unix timestamp, not something this NIP can detect. After Q-Day, a client following this NIP:

- MUST treat Schnorr signatures from an npub as insufficient to change that identity's key, profile ownership or follow graph on its own.
- MUST honour a valid rotation only if its commitment is pre-Q-Day.
- SHOULD, when several pre-Q-Day commitments exist for one npub, use the earliest anchored one, since a later one may be attacker-made.
- SHOULD treat a valid rotation as final for that old pubkey.

Before Q-Day, the old key continues to work normally. A holder may also rotate voluntarily using the same event.

## Security considerations

- **Nostr pubkeys are always public.** An attacker with a quantum computer can forge any Schnorr signature for any npub, including a commitment to the attacker's own shadow key. The only defence is time: the honest commitment must be anchored in Bitcoin before Q-Day. A commitment made after Q-Day proves nothing.
- **Relay availability.** Commitments and attestations must remain retrievable. Holders should keep their own copies of the commitment, the OTS proof and the shadow secret.
- **Shadow secret custody.** The shadow secret is the identity's only post-Q-Day authority. Keep it offline and separate from the nsec. A 48-byte seed may be backed up instead of the 64-byte secret.
- **Hash-only commitments.** Publishing the full shadow public key is harmless for SLH-DSA (its security does not depend on hiding the public key), but the `shadow-hash` tag leaves room for a hash-only variant.
- **Size.** Shadow signatures are 17 KB. Some relays limit event size; publishers should check relay limits.
- **Algorithm agility.** The algorithm field exists for future parameter sets. Verifiers MUST reject unknown algorithms.
