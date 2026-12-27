import "server-only";

import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
import { parsePublicSupabaseEnv } from "@/config/env";
import type { Database } from "@/types/database";

/**
 * Cookie-bound Server Component / Server Action / Route Handler Supabase client.
 * Always executes under the authenticated caller's JWT and PostgreSQL RLS policies.
 */
export async function createSupabaseServerClient() {
  const { url, key } = parsePublicSupabaseEnv();
  const cookieStore = await cookies();

  return createServerClient<Database>(url, key, {
    cookies: {
      getAll() {
        return cookieStore.getAll();
      },
      setAll(cookiesToSet) {
        try {
          cookiesToSet.forEach(({ name, value, options }) => {
            cookieStore.set(name, value, options);
          });
        } catch {
          // Called from a Server Component where cookie mutation is disallowed.
          // Session refresh is performed at the network boundary in src/proxy.ts.
        }
      },
    },
  });
}
