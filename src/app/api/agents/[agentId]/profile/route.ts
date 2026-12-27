import { NextResponse, type NextRequest } from "next/server";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  createSupabaseTrustRepository,
  getAuthorizedAgentProfile,
} from "@/features/trust/reputation";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";
import { uuidSchema } from "@/lib/validation/common";

export async function GET(
  _request: NextRequest,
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
  const parsed = uuidSchema.safeParse(agentId);
  if (!parsed.success) {
    return NextResponse.json(
      { error: { code: "INVALID_AGENT_ID", message: "Invalid agent identifier" } },
      { status: 400 }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Trust service is not configured" } },
      { status: 503 }
    );
  }

  const result = await getAuthorizedAgentProfile(
    { actorUserId: principal.userId, agentId: parsed.data },
    createSupabaseTrustRepository()
  );

  if (!result.ok) {
    return NextResponse.json(
      { error: { code: result.code, message: result.message } },
      { status: result.status }
    );
  }

  return NextResponse.json(result.data, { status: 200 });
}
