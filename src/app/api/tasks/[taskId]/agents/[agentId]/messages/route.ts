import { NextResponse, type NextRequest } from "next/server";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  KEY_RATE_LIMIT_WINDOW_MS,
  SlidingWindowRateLimiter,
} from "@/features/keys/rate-limit";
import { resolveSafeRequestId } from "@/features/keys/schemas";
import {
  createSupabaseMessageRepository,
  submitSignedAgentMessage,
} from "@/features/messages/service";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";
import { uuidSchema } from "@/lib/validation/common";

const messageGlobalLimiter = new SlidingWindowRateLimiter(10_000, {
  evictOldestWhenFull: false,
});
const messageResourceLimiter = new SlidingWindowRateLimiter(20_000, {
  evictOldestWhenFull: true,
});

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ taskId: string; agentId: string }> }
) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const { taskId, agentId } = await context.params;
  const parsedTaskId = uuidSchema.safeParse(taskId);
  const parsedAgentId = uuidSchema.safeParse(agentId);
  if (!parsedTaskId.success || !parsedAgentId.success) {
    return NextResponse.json(
      { error: { code: "INVALID_PARAMS", message: "Invalid task or agent identifier" } },
      { status: 400 }
    );
  }

  const globalLimit = messageGlobalLimiter.check(
    `msg_global:${principal.userId}`,
    60,
    KEY_RATE_LIMIT_WINDOW_MS
  );
  if (!globalLimit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many message requests" } },
      { status: 429, headers: { "Retry-After": String(globalLimit.retryAfterSeconds) } }
    );
  }

  const resourceLimit = messageResourceLimiter.check(
    `msg:${principal.userId}:${parsedTaskId.data}:${parsedAgentId.data}`,
    30,
    KEY_RATE_LIMIT_WINDOW_MS
  );
  if (!resourceLimit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many message requests" } },
      { status: 429, headers: { "Retry-After": String(resourceLimit.retryAfterSeconds) } }
    );
  }

  const body = await readBoundedJsonBody(request, 32 * 1024);
  if (!body.ok) {
    return NextResponse.json(
      { error: { code: body.code, message: body.message } },
      { status: body.status }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Messaging service is not configured" } },
      { status: 503 }
    );
  }

  const requestId = resolveSafeRequestId(request.headers.get("x-request-id"));
  const result = await submitSignedAgentMessage(
    {
      actorUserId: principal.userId,
      taskId: parsedTaskId.data,
      agentId: parsedAgentId.data,
      body: body.data,
      requestId,
    },
    createSupabaseMessageRepository()
  );

  if (!result.ok) {
    return NextResponse.json(
      { error: { code: result.code, message: result.message } },
      { status: result.status }
    );
  }

  return NextResponse.json(result.data, { status: 201 });
}
