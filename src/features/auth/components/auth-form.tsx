"use client";

import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import Link from "next/link";
import { useActionState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  signInAction,
  signUpAction,
  type AuthActionState,
} from "@/features/auth/actions";

const INITIAL_STATE: AuthActionState = {
  status: "idle",
  message: "",
};

interface AuthFormProps {
  mode: "login" | "register";
  nextPath?: string;
  supabaseReady: boolean;
}

export function AuthForm({ mode, nextPath, supabaseReady }: AuthFormProps) {
  const isLogin = mode === "login";
  const [state, formAction, pending] = useActionState(
    isLogin ? signInAction : signUpAction,
    INITIAL_STATE
  );

  const errorFor = (field: string) => state.fieldErrors?.[field]?.[0];

  return (
    <form action={formAction} className="space-y-4" noValidate>
      {!supabaseReady && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-md border border-warning/35 bg-warning-muted px-3 py-2.5 text-xs leading-relaxed text-warning"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Supabase environment variables are not configured yet. Configure{" "}
            <code className="font-mono text-foreground">.env.local</code> using{" "}
            <code className="font-mono text-foreground">.env.example</code> to
            enable authentication.
          </span>
        </div>
      )}

      {state.status === "error" && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-md border border-danger/35 bg-danger-muted px-3 py-2.5 text-xs leading-relaxed text-danger"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{state.message}</span>
        </div>
      )}

      {state.status === "success" && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-md border border-success/35 bg-success-muted px-3 py-2.5 text-xs leading-relaxed text-success"
        >
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{state.message}</span>
        </div>
      )}

      {isLogin && nextPath && (
        <input type="hidden" name="next" value={nextPath} />
      )}

      {!isLogin && (
        <div className="space-y-1.5">
          <Label htmlFor="displayName">Operator Display Name</Label>
          <Input
            id="displayName"
            name="displayName"
            autoComplete="name"
            placeholder="Alex Rivera"
            required
            aria-invalid={Boolean(errorFor("displayName"))}
          />
          {errorFor("displayName") && (
            <p className="text-xs text-danger">{errorFor("displayName")}</p>
          )}
        </div>
      )}

      <div className="space-y-1.5">
        <Label htmlFor="email">Work Email</Label>
        <Input
          id="email"
          name="email"
          type="email"
          autoComplete="email"
          placeholder="operator@domain.dev"
          required
          aria-invalid={Boolean(errorFor("email"))}
        />
        {errorFor("email") && (
          <p className="text-xs text-danger">{errorFor("email")}</p>
        )}
      </div>

      <div className="space-y-1.5">
        <Label htmlFor="password">Password</Label>
        <Input
          id="password"
          name="password"
          type="password"
          autoComplete={isLogin ? "current-password" : "new-password"}
          placeholder={isLogin ? "Enter your password" : "Min. 10 chars, A-z, 0-9"}
          required
          aria-invalid={Boolean(errorFor("password"))}
        />
        {errorFor("password") && (
          <p className="text-xs text-danger">{errorFor("password")}</p>
        )}
      </div>

      {!isLogin && (
        <div className="space-y-1.5">
          <Label htmlFor="confirmPassword">Confirm Password</Label>
          <Input
            id="confirmPassword"
            name="confirmPassword"
            type="password"
            autoComplete="new-password"
            placeholder="Re-enter your password"
            required
            aria-invalid={Boolean(errorFor("confirmPassword"))}
          />
          {errorFor("confirmPassword") && (
            <p className="text-xs text-danger">{errorFor("confirmPassword")}</p>
          )}
        </div>
      )}

      <Button
        type="submit"
        className="w-full"
        disabled={pending || !supabaseReady}
        aria-busy={pending}
      >
        {pending && (
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
        )}
        <span>{isLogin ? "Sign in to console" : "Create operator account"}</span>
      </Button>

      <div className="border-t border-border pt-4 text-center text-xs text-muted-foreground">
        {isLogin ? (
          <>
            Need an operator account?{" "}
            <Link
              href="/register"
              className="font-medium text-primary-hover hover:underline"
            >
              Register
            </Link>
          </>
        ) : (
          <>
            Already have an account?{" "}
            <Link
              href="/login"
              className="font-medium text-primary-hover hover:underline"
            >
              Sign in
            </Link>
          </>
        )}
      </div>
    </form>
  );
}
