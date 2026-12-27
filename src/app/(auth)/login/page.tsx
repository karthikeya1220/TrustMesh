import type { Metadata } from "next";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { isSupabaseConfigured } from "@/config/env";
import { AuthForm } from "@/features/auth/components/auth-form";
import { sanitizeRedirectPath } from "@/features/auth/utils";

export const metadata: Metadata = {
  title: "Sign in",
};

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string; error?: string }>;
}) {
  const params = await searchParams;
  const nextPath = sanitizeRedirectPath(params.next, "/dashboard");
  const supabaseReady = isSupabaseConfigured();

  return (
    <Card className="border-border-strong">
      <CardHeader>
        <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-primary-hover">
          Operator Authentication
        </p>
        <CardTitle className="text-lg">Sign in to TRUSTMESH</CardTitle>
        <CardDescription>
          Sessions are verified server-side with cookie-bound Supabase Auth
          claims.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {params.error && (
          <div
            role="alert"
            className="rounded-md border border-danger/35 bg-danger-muted px-3 py-2 text-xs text-danger"
          >
            Authentication callback did not complete. Please sign in again.
          </div>
        )}
        <AuthForm
          mode="login"
          nextPath={nextPath}
          supabaseReady={supabaseReady}
        />
      </CardContent>
    </Card>
  );
}
