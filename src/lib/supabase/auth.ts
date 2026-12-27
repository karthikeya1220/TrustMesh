import "server-only";

import { redirect } from "next/navigation";
import { isSupabaseConfigured } from "@/config/env";
import { createSupabaseServerClient } from "@/lib/supabase/server";
import type { AuthenticatedPrincipal } from "@/types/domain";

export interface JwtClaimsLike {
  sub?: unknown;
  email?: unknown;
  session_id?: unknown;
  exp?: unknown;
}

/**
 * Extracts a normalized principal strictly from verified JWT claims.
 * Returns null if required subject claim is missing or expired.
 */
export function extractPrincipalFromClaims(
  claims: JwtClaimsLike | null | undefined,
  nowEpochSeconds: number = Math.floor(Date.now() / 1000)
): AuthenticatedPrincipal | null {
  if (!claims || typeof claims.sub !== "string" || claims.sub.length === 0) {
    return null;
  }

  if (typeof claims.exp === "number" && claims.exp <= nowEpochSeconds) {
    return null;
  }

  return {
    userId: claims.sub,
    email: typeof claims.email === "string" ? claims.email : null,
    sessionId:
      typeof claims.session_id === "string" ? claims.session_id : null,
  };
}

/**
 * Verifies the caller's identity using supabase.auth.getClaims().
 * Never trusts getSession() alone for authorization decisions.
 */
export async function getVerifiedPrincipal(): Promise<AuthenticatedPrincipal | null> {
  if (!isSupabaseConfigured()) {
    return null;
  }

  try {
    const supabase = await createSupabaseServerClient();
    const { data, error } = await supabase.auth.getClaims();

    if (error || !data?.claims) {
      return null;
    }

    return extractPrincipalFromClaims(data.claims as JwtClaimsLike);
  } catch {
    return null;
  }
}

/**
 * Authoritative server-side auth gate for protected Server Components & Layouts.
 * Redirects unauthenticated visitors to /login.
 */
export async function requireAuthenticatedUser(
  loginPath: string = "/login"
): Promise<AuthenticatedPrincipal> {
  const principal = await getVerifiedPrincipal();
  if (!principal) {
    redirect(loginPath);
  }
  return principal;
}
