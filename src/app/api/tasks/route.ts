import { NextResponse, type NextRequest } from "next/server";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  KEY_RATE_LIMIT_WINDOW_MS,
  SlidingWindowRateLimiter,
} from "@/features/keys/rate-limit";
import { resolveSafeRequestId } from "@/features/keys/schemas";
import {
  createSupabaseTaskRepository,
  createTask,
} from "@/features/tasks/orchestrator";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";

const taskCreateLimiter = new SlidingWindowRateLimiter(10_000, {
  evictOldestWhenFull: false,
});

export async function POST(request: NextRequest) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const limit = taskCreateLimiter.check(
    `task_create:${principal.userId}`,
    20,
    KEY_RATE_LIMIT_WINDOW_MS
  );
  if (!limit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many task creation requests" } },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSeconds) } }
    );
  }

  const body = await readBoundedJsonBody(request, 16 * 1024);
  if (!body.ok) {
    return NextResponse.json(
      { error: { code: body.code, message: body.message } },
      { status: body.status }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Task service is not configured" } },
      { status: 503 }
    );
  }

  const requestId = resolveSafeRequestId(request.headers.get("x-request-id"));
  const result = await createTask(
    {
      actorUserId: principal.userId,
      body: body.data,
      requestId,
    },
    createSupabaseTaskRepository()
  );

  if (!result.ok) {
    return NextResponse.json(
      { error: { code: result.code, message: result.message } },
      { status: result.status }
    );
  }

  return NextResponse.json(result.data, { status: 201 });
}
