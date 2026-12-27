import { z } from "zod";

export const CANONICAL_DOMAIN_PREFIX = "TRUSTMESH-SIG-V1" as const;
export const ENVELOPE_VERSION = "tm-ed25519-v1" as const;

export const MAX_CANONICAL_BYTES = 4096;
export const MAX_RECEIPT_SUMMARY_CHARS = 2000;
export const MAX_RECEIPT_SUMMARY_BYTES = 8000;
export const MIN_NONCE_BYTES = 16;
export const MAX_NONCE_BYTES = 32;

const LOWERCASE_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KEY_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,63}$/;
const SHA256_LOWER_HEX_RE = /^[a-f0-9]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
export const RFC3339_UTC_SECONDS_RE =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/;

export const signingActionSchema = z.enum([
  "pop.challenge",
  "message.submit",
  "receipt.submit",
]);

export const canonicalMessageTypeSchema = z.enum([
  "pop",
  "receipt",
  "text",
  "proposal",
  "status",
  "evidence_ref",
]);

const lowercaseUuidSchema = z
  .string()
  .regex(LOWERCASE_UUID_RE, "Must be a canonical lowercase UUID");

export const rfc3339UtcSchema = z
  .string()
  .regex(
    RFC3339_UTC_SECONDS_RE,
    "Timestamp must be strict RFC 3339 UTC second precision (YYYY-MM-DDTHH:MM:SSZ)"
  )
  .refine((value) => {
    const parsed = new Date(value);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === `${value.slice(0, 19)}.000Z`;
  }, "Timestamp is not a valid calendar date");

const nonceSchema = z
  .string()
  .regex(BASE64URL_RE, "Nonce must be unpadded base64url")
  .refine((value) => {
    if (value.includes("=")) return false;
    const decoded = Buffer.from(value, "base64url");
    return (
      decoded.length >= MIN_NONCE_BYTES &&
      decoded.length <= MAX_NONCE_BYTES &&
      decoded.toString("base64url") === value
    );
  }, `Nonce must decode canonically to ${MIN_NONCE_BYTES}-${MAX_NONCE_BYTES} bytes`);

export const canonicalEnvelopeSchema = z
  .object({
    version: z.literal(ENVELOPE_VERSION),
    action: signingActionSchema,
    agent_id: lowercaseUuidSchema,
    key_id: z
      .string()
      .regex(KEY_ID_RE, "key_id must match global identifier format"),
    key_version: z.number().int().min(1).max(2_147_483_647),
    task_id: z.union([lowercaseUuidSchema, z.literal("none")]),
    message_type: canonicalMessageTypeSchema,
    nonce: nonceSchema,
    timestamp: rfc3339UtcSchema,
    payload_hash: z
      .string()
      .regex(
        SHA256_LOWER_HEX_RE,
        "payload_hash must be a 64-character lowercase SHA-256 hex digest"
      ),
  })
  .strict()
  .superRefine((env, ctx) => {
    if (env.action === "pop.challenge") {
      if (env.task_id !== "none") {
        ctx.addIssue({
          code: "custom",
          path: ["task_id"],
          message: 'pop.challenge must bind task_id to "none"',
        });
      }
      if (env.message_type !== "pop") {
        ctx.addIssue({
          code: "custom",
          path: ["message_type"],
          message: 'pop.challenge must use message_type "pop"',
        });
      }
    } else if (env.action === "receipt.submit") {
      if (env.task_id === "none") {
        ctx.addIssue({
          code: "custom",
          path: ["task_id"],
          message: "receipt.submit requires a canonical lowercase task_id UUID",
        });
      }
      if (env.message_type !== "receipt") {
        ctx.addIssue({
          code: "custom",
          path: ["message_type"],
          message: 'receipt.submit must use message_type "receipt"',
        });
      }
    } else {
      if (env.task_id === "none") {
        ctx.addIssue({
          code: "custom",
          path: ["task_id"],
          message: "message.submit requires a canonical lowercase task_id UUID",
        });
      }
      if (env.message_type === "pop" || env.message_type === "receipt") {
        ctx.addIssue({
          code: "custom",
          path: ["message_type"],
          message: `message.submit cannot use message_type "${env.message_type}"`,
        });
      }
    }
  });

export type SigningAction = z.infer<typeof signingActionSchema>;
export type CanonicalMessageType = z.infer<typeof canonicalMessageTypeSchema>;
export type CanonicalEnvelope = z.infer<typeof canonicalEnvelopeSchema>;

/**
 * Encodes a UTF-8 string using its exact byte length (never JS UTF-16 char length)
 * to eliminate delimiter-injection and multibyte ambiguity.
 */
function encodeLengthPrefixedUtf8(value: string): string {
  const byteLength = Buffer.byteLength(value, "utf8");
  return `${byteLength}:${value}`;
}

/**
 * Produces the deterministic, domain-separated, length-prefixed UTF-8 byte frame
 * for TM-ED25519-V1 signing and verification. Never uses JSON.stringify().
 *
 * NOTE: The timestamp field represents the envelope-claimed signing time, NOT
 * proof of historical server acceptance time (recorded separately as created_at).
 */
export function serializeCanonicalEnvelope(input: CanonicalEnvelope): Buffer {
  const env = canonicalEnvelopeSchema.parse(input);

  const lines = [
    CANONICAL_DOMAIN_PREFIX,
    encodeLengthPrefixedUtf8(env.version),
    encodeLengthPrefixedUtf8(env.action),
    encodeLengthPrefixedUtf8(env.agent_id),
    encodeLengthPrefixedUtf8(env.key_id),
    encodeLengthPrefixedUtf8(String(env.key_version)),
    encodeLengthPrefixedUtf8(env.task_id),
    encodeLengthPrefixedUtf8(env.message_type),
    encodeLengthPrefixedUtf8(env.nonce),
    encodeLengthPrefixedUtf8(env.timestamp),
    env.payload_hash,
  ];

  const serialized = Buffer.from(lines.join("\n"), "utf8");
  if (serialized.length > MAX_CANONICAL_BYTES) {
    throw new Error(
      `Canonical envelope exceeds maximum allowed size (${MAX_CANONICAL_BYTES} bytes)`
    );
  }

  return serialized;
}

/**
 * Formats the canonical receipt payload pre-image prior to SHA-256 hashing.
 * Uses exact UTF-8 byte-length prefixing for summary to prevent ambiguity.
 */
export function serializeReceiptPayload(
  artifactHash: string,
  summary: string
): Buffer {
  if (!SHA256_LOWER_HEX_RE.test(artifactHash)) {
    throw new Error(
      "artifact_hash must be a 64-character lowercase SHA-256 hex digest"
    );
  }
  if (typeof summary !== "string") {
    throw new Error("Receipt summary must be a string");
  }
  if (
    summary.length > MAX_RECEIPT_SUMMARY_CHARS ||
    Buffer.byteLength(summary, "utf8") > MAX_RECEIPT_SUMMARY_BYTES
  ) {
    throw new Error(
      `Receipt summary exceeds maximum allowed length (${MAX_RECEIPT_SUMMARY_CHARS} chars / ${MAX_RECEIPT_SUMMARY_BYTES} bytes)`
    );
  }
  const encodedSummary = encodeLengthPrefixedUtf8(summary);
  return Buffer.from(`${artifactHash}\n${encodedSummary}`, "utf8");
}
