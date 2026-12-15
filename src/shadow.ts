/**
 * SLH-DSA shadow keys and domain-separated binding messages.
 */
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { hexToBytes, zeroize } from './encoding.js';
import { assertBytes } from './event.js';
import type { ShadowKeyPair } from './types.js';

/** Algorithm identifier carried in events. */
export const SHADOW_ALGORITHM = 'slh-dsa-sha2-128f';
export const SHADOW_PUBLIC_KEY_BYTES = 32;
export const SHADOW_SECRET_KEY_BYTES = 64;
export const SHADOW_SEED_BYTES = 48;
export const SHADOW_SIGNATURE_BYTES = 17088;

/** FIPS 205 context string applied to every shadow signature made by this library. */
export const SHADOW_CONTEXT = 'nostr-pq-shadow/v1';

/** Message purposes. Each is a distinct domain; a signature for one never verifies as another. */
export type ShadowPurpose = 'commit' | 'rotate';

const DOMAIN: Record<ShadowPurpose, string> = {
  commit: 'nostr-pq-shadow/v1/commit',
  rotate: 'nostr-pq-shadow/v1/rotate',
};

const CONTEXT_BYTES = utf8ToBytes(SHADOW_CONTEXT);

/**
 * Generate a fresh SLH-DSA-SHA2-128f shadow keypair.
 * @param seed optional 48-byte seed for deterministic generation (backup / test vectors).
 *   The library does not retain or zeroise the caller's seed.
 */
export function generateShadowKey(seed?: Uint8Array): ShadowKeyPair {
  if (seed !== undefined) assertBytes(seed, SHADOW_SEED_BYTES, 'shadow seed');
  const { publicKey, secretKey } = slh_dsa_sha2_128f.keygen(seed);
  return { publicKey, secretKey };
}

/** Recover the 32-byte shadow public key embedded in a 64-byte SLH-DSA secret key. */
export function shadowPublicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  assertBytes(secretKey, SHADOW_SECRET_KEY_BYTES, 'shadow secret key');
  // FIPS 205: SK = SK.seed || SK.prf || PK.seed || PK.root
  return secretKey.slice(32, 64);
}

/** Zeroise a shadow keypair's secret material in place. */
export function destroyShadowKey(kp: ShadowKeyPair): void {
  zeroize(kp.secretKey);
}

function domainPrefix(purpose: ShadowPurpose): Uint8Array {
  const d = DOMAIN[purpose];
  if (!d) throw new Error(`unknown shadow purpose: ${String(purpose)}`);
  return concatBytes(utf8ToBytes(d), new Uint8Array([0]));
}

/**
 * Commitment binding message:
 * `"nostr-pq-shadow/v1/commit" || 0x00 || nostr_pubkey(32) || shadow_pubkey(32)`.
 */
export function commitmentMessage(nostrPubkeyHex: string, shadowPubkeyHex: string): Uint8Array {
  return concatBytes(
    domainPrefix('commit'),
    hexToBytes(nostrPubkeyHex, 32, 'nostr pubkey'),
    hexToBytes(shadowPubkeyHex, SHADOW_PUBLIC_KEY_BYTES, 'shadow pubkey'),
  );
}

/**
 * Rotation message:
 * `"nostr-pq-shadow/v1/rotate" || 0x00 || old_pubkey(32) || new_pubkey(32) || shadow_pubkey(32) || commitment_id(32)`.
 */
export function rotationMessage(
  oldPubkeyHex: string,
  newPubkeyHex: string,
  shadowPubkeyHex: string,
  commitmentIdHex: string,
): Uint8Array {
  return concatBytes(
    domainPrefix('rotate'),
    hexToBytes(oldPubkeyHex, 32, 'old pubkey'),
    hexToBytes(newPubkeyHex, 32, 'new pubkey'),
    hexToBytes(shadowPubkeyHex, SHADOW_PUBLIC_KEY_BYTES, 'shadow pubkey'),
    hexToBytes(commitmentIdHex, 32, 'commitment id'),
  );
}

/** Sign a binding message with the shadow secret key (FIPS 205 pure mode, library context). */
export function shadowSign(message: Uint8Array, shadowSecretKey: Uint8Array): Uint8Array {
  assertBytes(shadowSecretKey, SHADOW_SECRET_KEY_BYTES, 'shadow secret key');
  if (!(message instanceof Uint8Array)) throw new TypeError('message: expected Uint8Array');
  return slh_dsa_sha2_128f.sign(message, shadowSecretKey, { context: CONTEXT_BYTES });
}

/**
 * Verify a shadow signature. Never throws: malformed sizes or types return false.
 */
export function verifyShadowSignature(
  signature: Uint8Array,
  message: Uint8Array,
  shadowPublicKey: Uint8Array,
): boolean {
  try {
    if (!(signature instanceof Uint8Array) || signature.length !== SHADOW_SIGNATURE_BYTES) return false;
    if (!(message instanceof Uint8Array)) return false;
    if (!(shadowPublicKey instanceof Uint8Array) || shadowPublicKey.length !== SHADOW_PUBLIC_KEY_BYTES) {
      return false;
    }
    return slh_dsa_sha2_128f.verify(signature, message, shadowPublicKey, { context: CONTEXT_BYTES });
  } catch {
    return false;
  }
}
