import { createBrowserClient } from "@supabase/ssr";
import { parsePublicSupabaseEnv } from "@/config/env";
import type { Database } from "@/types/database";

/**
 * Browser-side Supabase client.
 * Uses only public/publishable credentials and executes strictly under caller RLS.
 */
export function createSupabaseBrowserClient() {
  const { url, key } = parsePublicSupabaseEnv({
    NEXT_PUBLIC_APP_URL: process.env.NEXT_PUBLIC_APP_URL,
    NEXT_PUBLIC_SUPABASE_URL: process.env.NEXT_PUBLIC_SUPABASE_URL,
    NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY:
      process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
    NEXT_PUBLIC_SUPABASE_ANON_KEY: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
  });

  return createBrowserClient<Database>(url, key);
}
