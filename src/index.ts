/**
 * nostr-pq-shadow: post-quantum shadow keys for Nostr identities.
 *
 * @packageDocumentation
 */
export * from './types.js';
export { bytesToBase64, base64ToBytes, bytesToHex, hexToBytes, zeroize } from './encoding.js';
export {
  MAX_EVENT_BYTES,
  serializeEvent,
  getEventHash,
  getPublicKeyHex,
  signEvent,
  verifyEventSignature,
  eventByteLength,
} from './event.js';
export {
  SHADOW_ALGORITHM,
  SHADOW_CONTEXT,
  SHADOW_PUBLIC_KEY_BYTES,
  SHADOW_SECRET_KEY_BYTES,
  SHADOW_SEED_BYTES,
  SHADOW_SIGNATURE_BYTES,
  generateShadowKey,
  shadowPublicKeyFromSecret,
  destroyShadowKey,
  commitmentMessage,
  rotationMessage,
  shadowSign,
  verifyShadowSignature,
} from './shadow.js';
export type { ShadowPurpose } from './shadow.js';
export {
  KIND_SHADOW_COMMITMENT,
  DEFAULT_COMMITMENT_CONTENT,
  buildCommitmentEvent,
  createCommitment,
  verifyCommitment,
} from './commitment.js';
export type { CreateCommitmentOptions } from './commitment.js';
export { KIND_SHADOW_ROTATION, createRotation, verifyRotation } from './rotation.js';
export type { CreateRotationOptions } from './rotation.js';
export {
  KIND_OTS_ATTESTATION,
  OTS_HEADER_MAGIC,
  MAX_OTS_PROOF_BYTES,
  otsDigest,
  parseOtsProofHeader,
  buildOtsAttestation,
  parseOtsAttestation,
  verifyCommitmentTimestamp,
} from './ots.js';
export type { ParsedOtsProof, ParsedOtsAttestation, OtsBitcoinAttestation, OtsProofVerifier } from './ots.js';
