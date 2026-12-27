"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";
import Link from "next/link";
import { Button } from "@/components/ui/button";

export default function RootError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-background px-6 py-16">
      <div className="w-full max-w-md rounded-md border border-border bg-surface p-6">
        <div className="flex items-center gap-2.5 text-danger">
          <AlertTriangle className="h-5 w-5 shrink-0" aria-hidden="true" />
          <span className="font-mono text-xs uppercase tracking-wider">
            Application Error
          </span>
        </div>
        <h1 className="mt-3 text-lg font-semibold text-foreground">
          Something interrupted this view
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
          An unexpected error occurred while rendering this page. No sensitive
          diagnostics are exposed in the browser.
        </p>
        {error.digest && (
          <p className="mt-3 rounded-md border border-border bg-background px-3 py-2 font-mono text-[11px] text-subtle-foreground">
            Reference: {error.digest}
          </p>
        )}
        <div className="mt-5 flex items-center gap-2.5">
          <Button onClick={reset} size="sm">
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            Try again
          </Button>
          <Button asChild variant="secondary" size="sm">
            <Link href="/">Return home</Link>
          </Button>
        </div>
      </div>
    </main>
  );
}
