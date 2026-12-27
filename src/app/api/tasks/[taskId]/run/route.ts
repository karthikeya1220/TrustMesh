import { NextResponse, type NextRequest } from "next/server";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  KEY_RATE_LIMIT_WINDOW_MS,
  SlidingWindowRateLimiter,
} from "@/features/keys/rate-limit";
import { resolveSafeRequestId } from "@/features/keys/schemas";
import {
  createSupabaseTaskRepository,
  runTaskOrchestration,
} from "@/features/tasks/orchestrator";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";
import { uuidSchema } from "@/lib/validation/common";

const taskRunLimiter = new SlidingWindowRateLimiter(10_000, {
  evictOldestWhenFull: false,
});

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ taskId: string }> }
) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const { taskId } = await context.params;
  const parsedTaskId = uuidSchema.safeParse(taskId);
  if (!parsedTaskId.success) {
    return NextResponse.json(
      { error: { code: "INVALID_TASK_ID", message: "Invalid task identifier" } },
      { status: 400 }
    );
  }

  const limit = taskRunLimiter.check(
    `task_run:${principal.userId}`,
    10,
    KEY_RATE_LIMIT_WINDOW_MS
  );
  if (!limit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many orchestration requests" } },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSeconds) } }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Orchestration service is not configured" } },
      { status: 503 }
    );
  }

  const requestId = resolveSafeRequestId(request.headers.get("x-request-id"));
  const result = await runTaskOrchestration(
    {
      actorUserId: principal.userId,
      taskId: parsedTaskId.data,
      requestId,
    },
    createSupabaseTaskRepository()
  );

  if (!result.ok) {
    return NextResponse.json(
      {
        error: {
          code: result.code,
          message: result.message,
          ...(result.details ? { details: result.details } : {}),
        },
      },
      { status: result.status }
    );
  }

  return NextResponse.json(result.data, { status: 200 });
}
