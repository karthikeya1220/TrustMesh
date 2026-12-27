import { z } from "zod";
import { rfc3339UtcSchema } from "@/lib/crypto/canonical";
import { uuidSchema } from "@/lib/validation/common";

export const KEY_ID_SCHEMA = z
  .string()
  .trim()
  .regex(
    /^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,63}$/,
    "key_id must be 4-64 chars starting with alphanumeric"
  );

export const SAFE_REQUEST_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;

/**
 * Accepts caller-provided x-request-id only when it matches the strict safe
 * token pattern; otherwise generates a fresh server-side UUID.
 */
export function resolveSafeRequestId(headerValue: string | null): string {
  if (headerValue !== null && SAFE_REQUEST_ID_RE.test(headerValue)) {
    return headerValue;
  }
  return globalThis.crypto.randomUUID();
}

export const keyRegistrationBodySchema = z
  .object({
    key_id: KEY_ID_SCHEMA,
    algorithm: z.literal("ed25519"),
    public_key_pem: z.string().min(32).max(4096),
    expires_at: rfc3339UtcSchema.optional(),
  })
  .strict();

export const keyPopVerifyBodySchema = z
  .object({
    challenge: z
      .string()
      .regex(/^[A-Za-z0-9_-]{43}$/, "Invalid challenge encoding"),
    nonce: z.string().min(22).max(43),
    timestamp: rfc3339UtcSchema,
    signature: z
      .string()
      .regex(/^[A-Za-z0-9_-]{86}$/, "Invalid Ed25519 signature encoding"),
  })
  .strict();

export const agentIdParamSchema = uuidSchema;
export const keyIdParamSchema = KEY_ID_SCHEMA;

export type KeyRegistrationBody = z.infer<typeof keyRegistrationBodySchema>;
export type KeyPopVerifyBody = z.infer<typeof keyPopVerifyBodySchema>;
