import {
  createHash,
  createPublicKey,
  randomBytes,
  verify,
  type KeyObject,
} from "node:crypto";
import {
  MIN_NONCE_BYTES,
  serializeCanonicalEnvelope,
  type CanonicalEnvelope,
} from "./canonical";

export const MAX_PUBLIC_KEY_PEM_BYTES = 4096;
export const MAX_HASH_PAYLOAD_BYTES = 1024 * 1024; // 1 MiB bounded limit
export const ED25519_SIGNATURE_BYTES = 64;
export const ED25519_SIGNATURE_B64URL_LENGTH = 86;

const PRIVATE_KEY_MARKER_RE = /PRIVATE\s+KEY/i;
const SPKI_PEM_STRICT_RE =
  /^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/]{1,76}\r?\n)*[A-Za-z0-9+/=]{1,76}\r?\n-----END PUBLIC KEY-----\r?\n?$/;
const SIGNATURE_B64URL_RE = /^[A-Za-z0-9_-]{86}$/;

/**
 * Computes a bounded lowercase SHA-256 hex digest over exact UTF-8 bytes or a Buffer.
 */
export function sha256Hex(payload: string | Uint8Array): string {
  const byteLength =
    typeof payload === "string"
      ? Buffer.byteLength(payload, "utf8")
      : payload.byteLength;

  if (byteLength > MAX_HASH_PAYLOAD_BYTES) {
    throw new Error(
      `Payload exceeds maximum hashable size (${MAX_HASH_PAYLOAD_BYTES} bytes)`
    );
  }

  return createHash("sha256").update(payload).digest("hex");
}

/**
 * Generates a cryptographically secure unpadded base64url nonce (default 24 bytes = 192 bits).
 */
export function generateNonce(byteLength: number = 24): string {
  if (!Number.isInteger(byteLength) || byteLength < MIN_NONCE_BYTES || byteLength > 32) {
    throw new Error("Nonce byte length must be an integer between 16 and 32");
  }
  return randomBytes(byteLength).toString("base64url");
}

export interface ValidatedEd25519PublicKey {
  keyObject: KeyObject;
  normalizedPem: string;
  fingerprintHex: string;
}

/**
 * Strictly validates an Ed25519 SPKI public key PEM using Node.js built-in crypto.
 * Rejects private-key PEMs, malformed PEM wrappers, trailing garbage, and non-Ed25519 algorithms.
 */
export function parseEd25519PublicKeyPem(
  pem: string
): ValidatedEd25519PublicKey {
  if (typeof pem !== "string") {
    throw new Error("Public key PEM must be a string");
  }

  const trimmed = pem.trim();
  const byteLen = Buffer.byteLength(trimmed, "utf8");
  if (byteLen === 0 || byteLen > MAX_PUBLIC_KEY_PEM_BYTES) {
    throw new Error(
      `Public key PEM must be between 1 and ${MAX_PUBLIC_KEY_PEM_BYTES} bytes`
    );
  }

  if (PRIVATE_KEY_MARKER_RE.test(trimmed)) {
    throw new Error("Private key PEM input is strictly prohibited");
  }

  if (!SPKI_PEM_STRICT_RE.test(trimmed)) {
    throw new Error("Invalid SPKI public key PEM format");
  }

  let keyObject: KeyObject;
  try {
    keyObject = createPublicKey({
      key: trimmed,
      format: "pem",
      type: "spki",
    });
  } catch {
    throw new Error("Malformed SPKI public key");
  }

  if (keyObject.type !== "public" || keyObject.asymmetricKeyType !== "ed25519") {
    throw new Error("Public key must use the Ed25519 algorithm");
  }

  const der = keyObject.export({ type: "spki", format: "der" });
  const normalizedPem = keyObject
    .export({ type: "spki", format: "pem" })
    .toString()
    .trim();
  const fingerprintHex = createHash("sha256").update(der).digest("hex");

  return { keyObject, normalizedPem, fingerprintHex };
}

/**
 * Computes the canonical SHA-256 fingerprint of a validated Ed25519 SPKI public key (DER bytes).
 */
export function computeEd25519KeyFingerprint(publicKeyPem: string): string {
  return parseEd25519PublicKeyPem(publicKeyPem).fingerprintHex;
}

/**
 * Decodes and validates a canonical unpadded base64url raw 64-byte Ed25519 signature.
 */
export function decodeEd25519Signature(signatureBase64Url: string): Buffer {
  if (
    typeof signatureBase64Url !== "string" ||
    signatureBase64Url.length !== ED25519_SIGNATURE_B64URL_LENGTH ||
    !SIGNATURE_B64URL_RE.test(signatureBase64Url)
  ) {
    throw new Error(
      "Signature must be an 86-character unpadded base64url-encoded 64-byte Ed25519 signature"
    );
  }

  const raw = Buffer.from(signatureBase64Url, "base64url");
  if (
    raw.length !== ED25519_SIGNATURE_BYTES ||
    raw.toString("base64url") !== signatureBase64Url
  ) {
    throw new Error("Signature is not canonically base64url-encoded");
  }

  return raw;
}

/**
 * Verifies a raw 64-byte Ed25519 signature over exact bytes against a validated SPKI public key.
 * Returns false on any verification error or malformed input (never throws).
 */
export function verifyEd25519Bytes(
  publicKeyPem: string,
  data: Uint8Array,
  signatureBase64Url: string
): boolean {
  try {
    const { keyObject } = parseEd25519PublicKeyPem(publicKeyPem);
    const sig = decodeEd25519Signature(signatureBase64Url);
    return verify(null, data, keyObject, sig);
  } catch {
    return false;
  }
}

/**
 * Verifies a TM-ED25519-V1 canonical envelope signature against a validated SPKI public key.
 * NOTE: A true return proves possession of the matching private key over this exact envelope;
 * it does NOT imply task authorization, reputation standing, or historical acceptance time.
 */
export function verifyCanonicalEnvelopeSignature(
  publicKeyPem: string,
  envelope: CanonicalEnvelope,
  signatureBase64Url: string
): boolean {
  try {
    const canonicalBytes = serializeCanonicalEnvelope(envelope);
    return verifyEd25519Bytes(publicKeyPem, canonicalBytes, signatureBase64Url);
  } catch {
    return false;
  }
}
