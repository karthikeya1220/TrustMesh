import { generateKeyPairSync } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { z } from "zod";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  KEY_RATE_LIMIT_WINDOW_MS,
  SlidingWindowRateLimiter,
} from "@/features/keys/rate-limit";
import { KEY_ID_SCHEMA, resolveSafeRequestId } from "@/features/keys/schemas";
import { submitSignedMessageBodySchema } from "@/features/messages/schemas";
import {
  createSupabaseMessageRepository,
  submitSignedAgentMessage,
} from "@/features/messages/service";
import { runSecurityLabAttack } from "@/features/security/lab";
import { createSupabaseTaskRepository } from "@/features/tasks/orchestrator";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";
import { uuidSchema } from "@/lib/validation/common";

const labLimiter = new SlidingWindowRateLimiter(10_000, {
  evictOldestWhenFull: false,
});

const labRequestSchema = z.discriminatedUnion("attack", [
  z
    .object({
      attack: z.literal("impersonation"),
      task_id: uuidSchema,
      agent_id: uuidSchema,
      key_id: KEY_ID_SCHEMA,
      key_version: z.number().int().min(1).max(2_147_483_647),
    })
    .strict(),
  z
    .object({
      attack: z.literal("replay"),
      task_id: uuidSchema,
      agent_id: uuidSchema,
      signed_message: submitSignedMessageBodySchema,
    })
    .strict(),
  z
    .object({
      attack: z.literal("unauthorized_task_access"),
      target_task_id: uuidSchema,
    })
    .strict(),
]);

/**
 * Runnable Security Lab endpoint executing real checks against TRUSTMESH's
 * messaging and task authorization handlers. Never accepts or stores private keys.
 */
export async function POST(request: NextRequest) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const limit = labLimiter.check(
    `sec_lab:${principal.userId}`,
    15,
    KEY_RATE_LIMIT_WINDOW_MS
  );
  if (!limit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many Security Lab requests" } },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSeconds) } }
    );
  }

  const rawBody = await readBoundedJsonBody(request, 32 * 1024);
  if (!rawBody.ok) {
    return NextResponse.json(
      { error: { code: rawBody.code, message: rawBody.message } },
      { status: rawBody.status }
    );
  }

  const parsed = labRequestSchema.safeParse(rawBody.data);
  if (!parsed.success) {
    return NextResponse.json(
      { error: { code: "INVALID_REQUEST", message: "Invalid Security Lab payload" } },
      { status: 400 }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Security Lab service is not configured" } },
      { status: 503 }
    );
  }

  const requestId = resolveSafeRequestId(request.headers.get("x-request-id"));
  const input = parsed.data;

  if (input.attack === "impersonation") {
    // Ephemeral throwaway key generated strictly in memory to prove signature rejection
    const { privateKey } = generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const result = await runSecurityLabAttack(
      {
        attack: "impersonation",
        actorUserId: principal.userId,
        taskId: input.task_id,
        agentId: input.agent_id,
        keyId: input.key_id,
        keyVersion: input.key_version,
        attackerPrivateKeyPem: privateKey,
        requestId,
      },
      { messageRepo: createSupabaseMessageRepository() }
    );
    return NextResponse.json(result, { status: 200 });
  }

  if (input.attack === "replay") {
    const repo = createSupabaseMessageRepository();
    const first = await submitSignedAgentMessage(
      {
        actorUserId: principal.userId,
        taskId: input.task_id,
        agentId: input.agent_id,
        body: input.signed_message,
        requestId: `${requestId}-1`,
      },
      repo
    );
    const second = await submitSignedAgentMessage(
      {
        actorUserId: principal.userId,
        taskId: input.task_id,
        agentId: input.agent_id,
        body: input.signed_message,
        requestId: `${requestId}-2`,
      },
      repo
    );
    return NextResponse.json(
      {
        attack: "replay",
        blocked: first.ok && !second.ok && second.code === "NONCE_REPLAYED",
        first_status: first.ok ? 201 : first.status,
        status: second.ok ? 201 : second.status,
        code: second.ok ? "ALLOWED" : second.code,
        summary:
          first.ok && !second.ok
            ? `First submission accepted (201); replay blocked with ${second.status} (${second.code}).`
            : "Unexpected replay test outcome.",
      },
      { status: 200 }
    );
  }

  const result = await runSecurityLabAttack(
    {
      attack: "unauthorized_task_access",
      attackerUserId: principal.userId,
      targetTaskId: input.target_task_id,
      requestId,
    },
    { taskRepo: createSupabaseTaskRepository() }
  );
  return NextResponse.json(result, { status: 200 });
}
