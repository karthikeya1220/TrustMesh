import { generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  serializeCanonicalEnvelope,
  type CanonicalEnvelope,
} from "@/lib/crypto/canonical";
import {
  computeEd25519KeyFingerprint,
  decodeEd25519Signature,
  generateNonce,
  MAX_HASH_PAYLOAD_BYTES,
  parseEd25519PublicKeyPem,
  sha256Hex,
  verifyCanonicalEnvelopeSignature,
  verifyEd25519Bytes,
} from "@/lib/crypto/ed25519";

function makeEd25519Pair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function makeEnvelope(overrides: Partial<CanonicalEnvelope> = {}): CanonicalEnvelope {
  return {
    version: "tm-ed25519-v1",
    action: "message.submit",
    agent_id: "11111111-1111-4111-8111-111111111111",
    key_id: "key-alpha-01",
    key_version: 1,
    task_id: "22222222-2222-4222-8222-222222222222",
    message_type: "text",
    nonce: generateNonce(24),
    timestamp: "2026-12-27T14:30:00Z",
    payload_hash: sha256Hex("hello trustmesh"),
    ...overrides,
  };
}

describe("Ed25519 cryptographic utilities", () => {
  it("validates SPKI Ed25519 public key and computes deterministic SHA-256 fingerprint", () => {
    const { publicKey } = makeEd25519Pair();
    const parsed = parseEd25519PublicKeyPem(publicKey);
    expect(parsed.fingerprintHex).toMatch(/^[a-f0-9]{64}$/);
    expect(computeEd25519KeyFingerprint(publicKey)).toBe(parsed.fingerprintHex);
    expect(parsed.keyObject.asymmetricKeyType).toBe("ed25519");
  });

  it("rejects private-key PEM, malformed PEM, trailing garbage, and non-Ed25519 keys", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    const rsa = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const ec = generateKeyPairSync("ec", {
      namedCurve: "prime256v1",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const x25519 = generateKeyPairSync("x25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    expect(() => parseEd25519PublicKeyPem(privateKey)).toThrow(/Private key/);
    expect(() => parseEd25519PublicKeyPem(rsa.privateKey)).toThrow(/Private key/);
    expect(() =>
      parseEd25519PublicKeyPem(
        "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----"
      )
    ).toThrow(/Private key/);
    expect(() =>
      parseEd25519PublicKeyPem(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
      )
    ).toThrow(/Private key/);
    expect(() =>
      parseEd25519PublicKeyPem("A".repeat(4097))
    ).toThrow(/between 1 and 4096 bytes/);
    expect(() => parseEd25519PublicKeyPem(rsa.publicKey)).toThrow(/Ed25519/);
    expect(() => parseEd25519PublicKeyPem(ec.publicKey)).toThrow(/Ed25519/);
    expect(() => parseEd25519PublicKeyPem(x25519.publicKey)).toThrow(/Ed25519/);
    expect(() => parseEd25519PublicKeyPem("not-a-pem")).toThrow(/Invalid SPKI/);
    expect(() =>
      parseEd25519PublicKeyPem(`${publicKey}\nextra-trailing-garbage`)
    ).toThrow(/Invalid SPKI/);
  });

  it("signs and verifies a valid canonical envelope and rejects altered payload or signature", () => {
    const { publicKey, privateKey } = makeEd25519Pair();
    const other = makeEd25519Pair();
    const env = makeEnvelope();
    const bytes = serializeCanonicalEnvelope(env);
    const sigB64Url = sign(null, bytes, privateKey).toString("base64url");

    expect(sigB64Url).toHaveLength(86);
    expect(decodeEd25519Signature(sigB64Url)).toHaveLength(64);
    expect(verifyCanonicalEnvelopeSignature(publicKey, env, sigB64Url)).toBe(true);

    // Wrong key
    expect(
      verifyCanonicalEnvelopeSignature(other.publicKey, env, sigB64Url)
    ).toBe(false);

    // Altered fields must fail
    expect(
      verifyCanonicalEnvelopeSignature(
        publicKey,
        { ...env, task_id: "33333333-3333-4333-8333-333333333333" },
        sigB64Url
      )
    ).toBe(false);
    expect(
      verifyCanonicalEnvelopeSignature(
        publicKey,
        { ...env, payload_hash: sha256Hex("tampered payload") },
        sigB64Url
      )
    ).toBe(false);
    expect(
      verifyCanonicalEnvelopeSignature(
        publicKey,
        { ...env, key_version: 2 },
        sigB64Url
      )
    ).toBe(false);

    // Altered signature byte (flip last char carefully)
    const sigBytes = Buffer.from(sigB64Url, "base64url");
    sigBytes[0] = (sigBytes[0] ?? 0) ^ 0xff;
    const tamperedSig = sigBytes.toString("base64url");
    expect(
      verifyCanonicalEnvelopeSignature(publicKey, env, tamperedSig)
    ).toBe(false);

    // Malformed / padded / short signature fails safely (returns false)
    expect(verifyEd25519Bytes(publicKey, bytes, `${sigB64Url}==`)).toBe(false);
    expect(verifyEd25519Bytes(publicKey, bytes, "short")).toBe(false);
  });

  it("enforces bounded payload hashing and nonce entropy constraints", () => {
    expect(sha256Hex("abc")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    expect(() => sha256Hex(new Uint8Array(MAX_HASH_PAYLOAD_BYTES + 1))).toThrow(
      /maximum hashable size/
    );
    expect(() => generateNonce(15)).toThrow(/between 16 and 32/);
    expect(() => generateNonce(33)).toThrow(/between 16 and 32/);
    expect(generateNonce(24)).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });
});
