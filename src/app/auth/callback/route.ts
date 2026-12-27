import { NextResponse, type NextRequest } from "next/server";
import { isSupabaseConfigured, tryGetPublicSupabaseEnv } from "@/config/env";
import {
  resolveSafeAppOrigin,
  sanitizeRedirectPath,
} from "@/features/auth/utils";
import { createSupabaseServerClient } from "@/lib/supabase/server";

/**
 * Handles Supabase Auth PKCE callback exchange.
 * Strict origin + redirect sanitization prevents open-redirect attacks.
 */
export async function GET(request: NextRequest) {
  const { searchParams } = request.nextUrl;
  const code = searchParams.get("code");
  const env = tryGetPublicSupabaseEnv();
  const origin = resolveSafeAppOrigin(env?.appUrl, request.nextUrl.origin);
  const nextPath = sanitizeRedirectPath(searchParams.get("next"), "/dashboard");

  if (!isSupabaseConfigured()) {
    return NextResponse.redirect(`${origin}/login?error=unconfigured`);
  }

  if (!code) {
    return NextResponse.redirect(`${origin}/login?error=missing_code`);
  }

  const supabase = await createSupabaseServerClient();
  const { error } = await supabase.auth.exchangeCodeForSession(code);

  if (error) {
    return NextResponse.redirect(`${origin}/login?error=auth_callback_failed`);
  }

  return NextResponse.redirect(`${origin}${nextPath}`);
}
