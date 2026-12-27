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

export const metadata: Metadata = {
  title: "Register",
};

export default function RegisterPage() {
  const supabaseReady = isSupabaseConfigured();

  return (
    <Card className="border-border-strong">
      <CardHeader>
        <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-primary-hover">
          Operator Provisioning
        </p>
        <CardTitle className="text-lg">Create your account</CardTitle>
        <CardDescription>
          New accounts start with the least-privilege{" "}
          <code className="font-mono text-foreground">operator</code> role via
          database trigger.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <AuthForm mode="register" supabaseReady={supabaseReady} />
      </CardContent>
    </Card>
  );
}
