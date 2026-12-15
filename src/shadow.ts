/**
 * SLH-DSA shadow keys, the algorithm registry and domain-separated binding messages.
 */
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { hexToBytes, zeroize } from './encoding.js';
import { assertBytes } from './event.js';
import type { ShadowKeyMaterial, ShadowKeyPair } from './types.js';

/** Default (and in this version, only enabled) algorithm, named as in the event tag. */
export const SHADOW_ALGORITHM = 'slh-dsa-sha2-128s';
export const SHADOW_PUBLIC_KEY_BYTES = 32;
export const SHADOW_SECRET_KEY_BYTES = 64;
/** FIPS 205 keygen seed length for the 128-bit parameter sets. */
export const SHADOW_SEED_BYTES = 48;
/** Length of the independent backup root from which the keygen seed is derived. */
export const SHADOW_ROOT_BYTES = 32;
export const SHADOW_SIGNATURE_BYTES = 7856;

interface SlhImpl {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(msg: Uint8Array, sk: Uint8Array, opts?: { context?: Uint8Array; extraEntropy?: Uint8Array | false }): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array, opts?: { context?: Uint8Array }): boolean;
}

/** Parameters for a shadow signature algorithm. */
export interface ShadowAlgorithm {
  name: string;
  pkBytes: number;
  skBytes: number;
  seedBytes: number;
  sigBytes: number;
  /** Disabled entries are known names that this version refuses to sign or verify. */
  enabled: boolean;
  impl?: SlhImpl;
}

/**
 * Internal algorithm registry. `slh-dsa-sha2-128f` is listed so the name is recognised,
 * but it is disabled in this version (see SPEC.md, size rationale).
 */
const ALGORITHMS: Record<string, ShadowAlgorithm> = {
  'slh-dsa-sha2-128s': {
    name: 'slh-dsa-sha2-128s',
    pkBytes: 32,
    skBytes: 64,
    seedBytes: 48,
    sigBytes: 7856,
    enabled: true,
    impl: slh_dsa_sha2_128s as unknown as SlhImpl,
  },
  'slh-dsa-sha2-128f': {
    name: 'slh-dsa-sha2-128f',
    pkBytes: 32,
    skBytes: 64,
    seedBytes: 48,
    sigBytes: 17088,
    enabled: false,
  },
};

/** Look up an enabled algorithm by its tag name. Throws `unsupported algorithm` otherwise. */
export function getShadowAlgorithm(name: unknown): ShadowAlgorithm & { impl: SlhImpl } {
  const a = typeof name === 'string' && Object.prototype.hasOwnProperty.call(ALGORITHMS, name) ? ALGORITHMS[name] : undefined;
  if (!a || !a.enabled || !a.impl) throw new Error('unsupported algorithm');
  return a as ShadowAlgorithm & { impl: SlhImpl };
}

/** Message purposes. Each has its own FIPS 205 context and message prefix. */
export type ShadowPurpose = 'commit' | 'rotate' | 'revoke';

const PURPOSES: readonly ShadowPurpose[] = ['commit', 'rotate', 'revoke'];

/** FIPS 205 context string for a purpose, e.g. `nostr-pq-shadow/v2/commit`. */
export function shadowContext(purpose: ShadowPurpose): string {
  if (!PURPOSES.includes(purpose)) throw new Error(`unknown shadow purpose: ${String(purpose)}`);
  return `nostr-pq-shadow/v2/${purpose}`;
}

function domainPrefix(purpose: ShadowPurpose): Uint8Array {
  return concatBytes(utf8ToBytes(shadowContext(purpose)), new Uint8Array([0]));
}

const KEYGEN_SALT_PREFIX = 'nostr-pq-shadow/seed/v2/';

/**
 * Derive the 48-byte FIPS 205 keygen seed from a 32-byte backup root:
 * `HKDF-SHA256(ikm = root, salt = "nostr-pq-shadow/seed/v2/" || alg, info = "", L = 48)`.
 * The root must be independent random entropy, never derived from a Nostr key.
 */
export function deriveShadowSeed(root: Uint8Array, algorithm: string = SHADOW_ALGORITHM): Uint8Array {
  assertBytes(root, SHADOW_ROOT_BYTES, 'shadow root');
  const alg = getShadowAlgorithm(algorithm);
  return hkdf(sha256, root, utf8ToBytes(KEYGEN_SALT_PREFIX + alg.name), new Uint8Array(0), alg.seedBytes);
}

/** Deterministic keypair from a 48-byte FIPS 205 keygen seed (low level; prefer roots). */
export function shadowKeyFromSeed(seed: Uint8Array, algorithm: string = SHADOW_ALGORITHM): ShadowKeyPair {
  const alg = getShadowAlgorithm(algorithm);
  assertBytes(seed, alg.seedBytes, 'shadow seed');
  const { publicKey, secretKey } = alg.impl.keygen(seed);
  return { publicKey, secretKey };
}

/** Deterministic keypair from a 32-byte backup root. */
export function shadowKeyFromRoot(root: Uint8Array, algorithm: string = SHADOW_ALGORITHM): ShadowKeyPair {
  const seed = deriveShadowSeed(root, algorithm);
  try {
    return shadowKeyFromSeed(seed, algorithm);
  } finally {
    zeroize(seed);
  }
}

/**
 * Generate a fresh shadow key from 32 bytes of independent CSPRNG entropy.
 * Back up `root` (see `encodeShadowRoot`); the keypair can always be rebuilt from it.
 */
export function generateShadowKey(): ShadowKeyMaterial {
  const root = randomBytes(SHADOW_ROOT_BYTES);
  return { root, keypair: shadowKeyFromRoot(root) };
}

/** Recover the 32-byte shadow public key embedded in a 64-byte SLH-DSA secret key. */
export function shadowPublicKeyFromSecret(secretKey: Uint8Array): Uint8Array {
  assertBytes(secretKey, SHADOW_SECRET_KEY_BYTES, 'shadow secret key');
  // FIPS 205: SK = SK.seed || SK.prf || PK.seed || PK.root
  return secretKey.slice(32, 64);
}

/** Zeroise secret material in place: a keypair's secret key, or a root plus keypair. */
export function destroyShadowKey(k: ShadowKeyPair | ShadowKeyMaterial): void {
  if ('keypair' in k) {
    zeroize(k.root, k.keypair.secretKey);
  } else {
    zeroize(k.secretKey);
  }
}

function algField(algorithm: string): Uint8Array {
  const b = utf8ToBytes(getShadowAlgorithm(algorithm).name);
  return concatBytes(new Uint8Array([b.length]), b);
}

/**
 * Commitment message:
 * `"nostr-pq-shadow/v2/commit" || 0x00 || len(alg)[1] || alg || nostr_pubkey[32] || shadow_pubkey[32]`.
 */
export function commitmentMessage(
  nostrPubkeyHex: string,
  shadowPubkeyHex: string,
  algorithm: string = SHADOW_ALGORITHM,
): Uint8Array {
  return concatBytes(
    domainPrefix('commit'),
    algField(algorithm),
    hexToBytes(nostrPubkeyHex, 32, 'nostr pubkey'),
    hexToBytes(shadowPubkeyHex, SHADOW_PUBLIC_KEY_BYTES, 'shadow pubkey'),
  );
}

/** 32 zero bytes as hex: the `prev` value for the first rotation from a commitment. */
export const ZERO_ID = '00'.repeat(32);

function u64be(n: number, label: string): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new TypeError(`${label}: expected non-negative safe integer`);
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Rotation message:
 * `"nostr-pq-shadow/v2/rotate" || 0x00 || old_pubkey[32] || new_pubkey[32] || shadow_pubkey[32]
 *  || commitment_id[32] || prev[32] || created_at[u64 BE]`.
 */
export function rotationMessage(
  oldPubkeyHex: string,
  newPubkeyHex: string,
  shadowPubkeyHex: string,
  commitmentIdHex: string,
  prevHex: string,
  createdAt: number,
): Uint8Array {
  return concatBytes(
    domainPrefix('rotate'),
    hexToBytes(oldPubkeyHex, 32, 'old pubkey'),
    hexToBytes(newPubkeyHex, 32, 'new pubkey'),
    hexToBytes(shadowPubkeyHex, SHADOW_PUBLIC_KEY_BYTES, 'shadow pubkey'),
    hexToBytes(commitmentIdHex, 32, 'commitment id'),
    hexToBytes(prevHex, 32, 'prev'),
    u64be(createdAt, 'created_at'),
  );
}

/**
 * Revocation message:
 * `"nostr-pq-shadow/v2/revoke" || 0x00 || old_shadow_pubkey[32] || commitment_id[32] || replacement_id[32]`
 * where `replacement_id` is all zeros when there is no replacement commitment.
 */
export function revocationMessage(
  oldShadowPubkeyHex: string,
  commitmentIdHex: string,
  replacementIdHex: string = ZERO_ID,
): Uint8Array {
  return concatBytes(
    domainPrefix('revoke'),
    hexToBytes(oldShadowPubkeyHex, SHADOW_PUBLIC_KEY_BYTES, 'shadow pubkey'),
    hexToBytes(commitmentIdHex, 32, 'commitment id'),
    hexToBytes(replacementIdHex, 32, 'replacement id'),
  );
}

/**
 * Sign a binding message with the shadow secret key: FIPS 205 pure mode, the purpose's
 * context string, deterministic signing (no extra randomness).
 */
export function shadowSign(
  purpose: ShadowPurpose,
  message: Uint8Array,
  shadowSecretKey: Uint8Array,
  algorithm: string = SHADOW_ALGORITHM,
): Uint8Array {
  const alg = getShadowAlgorithm(algorithm);
  assertBytes(shadowSecretKey, alg.skBytes, 'shadow secret key');
  if (!(message instanceof Uint8Array)) throw new TypeError('message: expected Uint8Array');
  const context = utf8ToBytes(shadowContext(purpose));
  return alg.impl.sign(message, shadowSecretKey, { context, extraEntropy: false });
}

/** Verify a shadow signature for a purpose. Never throws: anything malformed returns false. */
export function verifyShadowSignature(
  purpose: ShadowPurpose,
  signature: Uint8Array,
  message: Uint8Array,
  shadowPublicKey: Uint8Array,
  algorithm: string = SHADOW_ALGORITHM,
): boolean {
  try {
    const alg = getShadowAlgorithm(algorithm);
    if (!(signature instanceof Uint8Array) || signature.length !== alg.sigBytes) return false;
    if (!(message instanceof Uint8Array)) return false;
    if (!(shadowPublicKey instanceof Uint8Array) || shadowPublicKey.length !== alg.pkBytes) return false;
    const context = utf8ToBytes(shadowContext(purpose));
    return alg.impl.verify(signature, message, shadowPublicKey, { context });
  } catch {
    return false;
  }
}
