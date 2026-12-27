import "server-only";

import { createClient } from "@supabase/supabase-js";
import { parsePublicSupabaseEnv, parseServiceRoleKey } from "@/config/env";
import type { Database } from "@/types/database";

/**
 * Server-only privileged Supabase client (bypasses RLS).
 *
 * SECURITY CONTRACT:
 * - Never import this module into Client Components.
 * - Never expose its credentials or return unrestricted table dumps to browsers.
 * - Use ONLY for explicitly authorized internal server operations.
 */
export function createSupabaseAdminClient() {
  const { url } = parsePublicSupabaseEnv();
  const serviceRoleKey = parseServiceRoleKey();

  return createClient<Database>(url, serviceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  });
}
