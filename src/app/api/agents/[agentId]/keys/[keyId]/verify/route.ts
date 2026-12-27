import { NextResponse, type NextRequest } from "next/server";
import { isSupabaseConfigured, isServiceRoleConfigured } from "@/config/env";
import { checkKeyEndpointRateLimit } from "@/features/keys/rate-limit";
import {
  agentIdParamSchema,
  keyIdParamSchema,
  resolveSafeRequestId,
} from "@/features/keys/schemas";
import {
  createSupabaseKeyRepository,
  verifyAgentKeyPossession,
} from "@/features/keys/service";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ agentId: string; keyId: string }> }
) {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    return NextResponse.json(
      { error: { code: "UNAUTHORIZED", message: "Authentication required" } },
      { status: 401 }
    );
  }

  const { agentId, keyId } = await context.params;
  const parsedAgentId = agentIdParamSchema.safeParse(agentId);
  const parsedKeyId = keyIdParamSchema.safeParse(keyId);
  if (!parsedAgentId.success || !parsedKeyId.success) {
    return NextResponse.json(
      { error: { code: "INVALID_PARAMS", message: "Invalid agent or key identifier" } },
      { status: 400 }
    );
  }

  const limit = checkKeyEndpointRateLimit({
    kind: "verify",
    userId: principal.userId,
    resourceId: parsedKeyId.data,
  });
  if (!limit.allowed) {
    return NextResponse.json(
      { error: { code: "RATE_LIMITED", message: "Too many verification attempts" } },
      { status: 429, headers: { "Retry-After": String(limit.retryAfterSeconds) } }
    );
  }

  const body = await readBoundedJsonBody(request, 8 * 1024);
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
  const result = await verifyAgentKeyPossession(
    {
      actorUserId: principal.userId,
      agentId: parsedAgentId.data,
      keyId: parsedKeyId.data,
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

  return NextResponse.json(result.data, { status: 200 });
}
