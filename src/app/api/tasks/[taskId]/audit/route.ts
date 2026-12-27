import { NextResponse, type NextRequest } from "next/server";
import { isServiceRoleConfigured, isSupabaseConfigured } from "@/config/env";
import {
  createSupabaseTrustRepository,
  getAuthorizedTaskAuditTrail,
} from "@/features/trust/reputation";
import { getVerifiedPrincipal } from "@/lib/supabase/auth";
import { uuidSchema } from "@/lib/validation/common";

export async function GET(
  _request: NextRequest,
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
  const parsed = uuidSchema.safeParse(taskId);
  if (!parsed.success) {
    return NextResponse.json(
      { error: { code: "INVALID_TASK_ID", message: "Invalid task identifier" } },
      { status: 400 }
    );
  }

  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) {
    return NextResponse.json(
      { error: { code: "SERVICE_UNAVAILABLE", message: "Audit service is not configured" } },
      { status: 503 }
    );
  }

  const result = await getAuthorizedTaskAuditTrail(
    { actorUserId: principal.userId, taskId: parsed.data },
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
