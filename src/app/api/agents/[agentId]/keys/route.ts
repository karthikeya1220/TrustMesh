import { NextResponse, type NextRequest } from "next/server";
import { isSupabaseConfigured, isServiceRoleConfigured } from "@/config/env";
import { checkKeyEndpointRateLimit } from "@/features/keys/rate-limit";
import {
  agentIdParamSchema,
  resolveSafeRequestId,
} from "@/features/keys/schemas";
import {
  createSupabaseKeyRepository,
  registerAgentKey,
} from "@/features/keys/service";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ agentId: string }> }
) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const { agentId } = await context.params;
  const parsedAgentId = agentIdParamSchema.safeParse(agentId);
  if (!parsedAgentId.success) {
    return NextResponse.json(
      { error: { code: "INVALID_AGENT_ID", message: "Invalid agent identifier" } },
      { status: 400 }
    );
  }

  const limit = checkKeyEndpointRateLimit({
    kind: "register",
    userId: principal.userId,
    resourceId: parsedAgentId.data,
  });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many key registration requests" } },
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
      { error: { code: "SERVICE_UNAVAILABLE", message: "Key service is not configured" } },
      { status: 503 }
    );
  }

  const requestId = resolveSafeRequestId(request.headers.get("x-request-id"));
  const result = await registerAgentKey(
    {
      actorUserId: principal.userId,
      agentId: parsedAgentId.data,
      body: body.data,
      requestId,
    },
    createSupabaseKeyRepository()
  );

  if (!result.ok) {
    return NextResponse.json(
      { error: { code: result.code, message: result.message } },
      { status: result.status }
    );
  }

  return NextResponse.json(result.data, { status: 201 });
}
