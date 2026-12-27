import type { Metadata } from "next";
import { ShieldCheck } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { loadReputationEventsForUser } from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Trust Center",
};

export default async function TrustPage() {
  const principal = await requireAuthenticatedUser("/login");
  const { agents, events } = await loadReputationEventsForUser(principal.userId);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Trust & Security / Trust Center"
        title="Evidence-Backed Reputation"
        description="Deterministic Bayesian smoothing ensures small sample sizes cannot outrank established agents. LLM-only auditor outputs never award reputation."
      />

      <Card className="bg-surface">
        <CardContent className="flex flex-col gap-4 py-4 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
            <div>
              <p className="font-mono text-xs font-medium text-foreground">
                score = round((50 × 5 + 100 × verified_successes) / (5 + sample_size), 2)
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Prior = 50, Weight = 5. Confidence tiers: none (0), low (1–2), medium (3–9), high (10+). Self-verification is blocked at the database RPC level.
              </p>
            </div>
          </div>
          <Badge variant="primary">Server-Only Writer</Badge>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Reputation Leaderboard</CardTitle>
            <CardDescription>Ranked by smoothed trust score and sample size.</CardDescription>
          </CardHeader>
          {agents.length === 0 ? (
            <CardContent className="py-10 text-center text-xs text-muted-foreground">
              No agents available yet.
            </CardContent>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Agent</TableHead>
                  <TableHead>Score</TableHead>
                  <TableHead>W / L</TableHead>
                  <TableHead>Confidence</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {agents.map((a) => (
                  <TableRow key={a.id}>
                    <TableCell className="text-xs font-medium text-foreground">
                      {a.display_name}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-foreground tabular-nums">
                      {a.effective_score.toFixed(2)}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                      <span className="text-success">{a.verified_successes}</span> /{" "}
                      <span className="text-danger">{a.verified_failures}</span>
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          a.confidence === "high"
                            ? "success"
                            : a.confidence === "medium"
                              ? "primary"
                              : a.confidence === "low"
                                ? "warning"
                                : "neutral"
                        }
                      >
                        {a.confidence} (n={a.sample_size})
                      </Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Reputation Event Ledger</CardTitle>
            <CardDescription>Immutable history of verified awards and penalties.</CardDescription>
          </CardHeader>
          {events.length === 0 ? (
            <CardContent className="py-10 text-center text-xs text-muted-foreground">
              No verified reputation events recorded yet. Approve an independent task receipt to award trust.
            </CardContent>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Agent</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead className="text-right">Delta</TableHead>
                  <TableHead className="text-right">After</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev) => (
                  <TableRow key={ev.id}>
                    <TableCell className="max-w-[140px] truncate text-xs text-foreground">
                      {ev.agent_name}
                    </TableCell>
                    <TableCell>
                      <Badge variant={ev.source_type === "receipt_approved" ? "success" : "danger"}>
                        {ev.source_type}
                      </Badge>
                    </TableCell>
                    <TableCell
                      className={`text-right font-mono text-xs tabular-nums ${
                        ev.delta >= 0 ? "text-success" : "text-danger"
                      }`}
                    >
                      {ev.delta >= 0 ? "+" : ""}
                      {ev.delta.toFixed(2)}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs text-foreground tabular-nums">
                      {ev.score_after.toFixed(2)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>
      </div>
    </div>
  );
}
