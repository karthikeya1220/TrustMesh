"use client";

import { AlertTriangle, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export default function DashboardError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <Card className="max-w-xl border-danger/30">
      <CardHeader>
        <div className="flex items-center gap-2 text-danger">
          <AlertTriangle className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
          <span className="text-xs font-medium">Console boundary error</span>
        </div>
        <CardTitle className="text-base">Unable to load console view</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">
          The requested console section encountered a server or rendering error.
          Retry the request or verify environment configuration.
        </p>
        {error.digest && (
          <p className="rounded-lg border border-border bg-background px-3 py-2 font-mono text-xs text-subtle-foreground">
            Error reference: {error.digest}
          </p>
        )}
        <Button onClick={reset} size="sm">
          <RotateCcw className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
          Retry view
        </Button>
      </CardContent>
    </Card>
  );
}
