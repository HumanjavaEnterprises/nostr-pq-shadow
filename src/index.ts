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
  SHADOW_PUBLIC_KEY_BYTES,
  SHADOW_SECRET_KEY_BYTES,
  SHADOW_SEED_BYTES,
  SHADOW_ROOT_BYTES,
  SHADOW_SIGNATURE_BYTES,
  ZERO_ID,
  getShadowAlgorithm,
  shadowContext,
  deriveShadowSeed,
  generateShadowKey,
  shadowKeyFromRoot,
  shadowKeyFromSeed,
  shadowPublicKeyFromSecret,
  destroyShadowKey,
  commitmentMessage,
  rotationMessage,
  revocationMessage,
  shadowSign,
  verifyShadowSignature,
} from './shadow.js';
export type { ShadowPurpose, ShadowAlgorithm } from './shadow.js';
export { SHADOW_ROOT_HRP, encodeShadowRoot, decodeShadowRoot } from './backup.js';
export {
  KIND_SHADOW_COMMITMENT,
  DEFAULT_COMMITMENT_CONTENT,
  buildCommitmentEvent,
  createCommitment,
  verifyCommitment,
} from './commitment.js';
export type { CreateCommitmentOptions } from './commitment.js';
export {
  KIND_SHADOW_ROTATION,
  MAX_CANDIDATES,
  createRotation,
  verifyRotation,
  resolveRotations,
  verifyRotationChain,
} from './rotation.js';
export type { CreateRotationOptions, RotationResolution, RotationChainResult, RotationChainParams } from './rotation.js';
export { KIND_SHADOW_REVOCATION, createRevocation, verifyRevocation } from './revocation.js';
export type { CreateRevocationOptions } from './revocation.js';
export { resolveStanding } from './standing.js';
export type { StandingParams, StandingResult } from './standing.js';
export {
  KIND_OTS_ATTESTATION,
  OTS_HEADER_MAGIC,
  MAX_OTS_PROOF_BYTES,
  DEFAULT_MIN_DEPTH,
  otsDigest,
  parseOtsProofHeader,
  buildOtsAttestation,
  parseOtsAttestation,
  verifyCommitmentTimestamp,
} from './ots.js';
export type {
  OtsDigestVersion,
  ParsedOtsProof,
  ParsedOtsAttestation,
  OtsVerification,
  OtsProofVerifier,
  TimestampPolicy,
  TimestampResult,
  AnchoredTimestamp,
} from './ots.js';
