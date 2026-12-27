import { z } from "zod";
import { KEY_ID_SCHEMA } from "@/features/keys/schemas";
import { rfc3339UtcSchema } from "@/lib/crypto/canonical";
import { uuidSchema } from "@/lib/validation/common";

export const agentMessageTypeSchema = z.enum([
  "text",
  "proposal",
  "status",
  "evidence_ref",
]);

export const submitSignedMessageBodySchema = z
  .object({
    key_id: KEY_ID_SCHEMA,
    key_version: z.number().int().min(1).max(2_147_483_647),
    recipient_agent_id: uuidSchema.optional(),
    message_type: agentMessageTypeSchema,
    content: z.string().min(1).max(8000),
    nonce: z
      .string()
      .regex(/^[A-Za-z0-9_-]{22,43}$/, "Invalid nonce encoding"),
    timestamp: rfc3339UtcSchema,
    payload_hash: z
      .string()
      .regex(
        /^[a-f0-9]{64}$/,
        "payload_hash must be a 64-character lowercase SHA-256 hex digest"
      ),
    signature: z
      .string()
      .regex(/^[A-Za-z0-9_-]{86}$/, "Invalid Ed25519 signature encoding"),
  })
  .strict();

export type AgentMessageType = z.infer<typeof agentMessageTypeSchema>;
export type SubmitSignedMessageBody = z.infer<
  typeof submitSignedMessageBodySchema
>;
