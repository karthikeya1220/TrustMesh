import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";
import { tryGetPublicSupabaseEnv } from "@/config/env";
import { isProtectedRoute } from "@/config/navigation";
import { sanitizeRedirectPath } from "@/features/auth/utils";

function buildLoginRedirect(request: NextRequest): NextResponse {
  const loginUrl = request.nextUrl.clone();
  const safeNext = sanitizeRedirectPath(
    `${request.nextUrl.pathname}${request.nextUrl.search}`,
    "/dashboard"
  );
  loginUrl.pathname = "/login";
  loginUrl.search = "";
  if (safeNext && safeNext !== "/dashboard") {
    loginUrl.searchParams.set("next", safeNext);
  }
  return NextResponse.redirect(loginUrl);
}

/**
 * Next.js 16 proxy helper responsible for:
 * 1. Refreshing Supabase SSR session cookies via getClaims()
 * 2. Optimistically redirecting unauthenticated requests away from protected routes
 *
 * Authoritative authorization is ALWAYS re-verified in Server Components,
 * Server Actions, Route Handlers, and PostgreSQL RLS policies.
 */
export async function updateSession(request: NextRequest): Promise<NextResponse> {
  const env = tryGetPublicSupabaseEnv();

  // Fail closed on protected routes when Supabase environment is not yet configured.
  if (!env) {
    if (isProtectedRoute(request.nextUrl.pathname)) {
      return buildLoginRedirect(request);
    }
    return NextResponse.next({ request });
  }

  let supabaseResponse = NextResponse.next({ request });

  const supabase = createServerClient(env.url, env.key, {
    cookies: {
      getAll() {
        return request.cookies.getAll();
      },
      setAll(cookiesToSet) {
        cookiesToSet.forEach(({ name, value }) => {
          request.cookies.set(name, value);
        });
        supabaseResponse = NextResponse.next({ request });
        cookiesToSet.forEach(({ name, value, options }) => {
          supabaseResponse.cookies.set(name, value, options);
        });
      },
    },
  });

  const { data, error } = await supabase.auth.getClaims();
  const isAuthenticated = Boolean(
    !error && data?.claims && typeof data.claims.sub === "string"
  );

  if (!isAuthenticated && isProtectedRoute(request.nextUrl.pathname)) {
    const redirectResponse = buildLoginRedirect(request);
    supabaseResponse.cookies.getAll().forEach((cookie) => {
      redirectResponse.cookies.set(cookie);
    });
    return redirectResponse;
  }

  return supabaseResponse;
}
