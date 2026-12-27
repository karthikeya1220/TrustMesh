import type { Metadata } from "next";
import Link from "next/link";
import {
  ArrowUpRight,
  Bot,
  ShieldAlert,
} from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { loadOverviewSnapshot } from "@/features/dashboard/queries";
import { requireAuthenticatedUser } from "@/lib/supabase/auth";

export const metadata: Metadata = {
  title: "Overview",
};

function statusVariant(status: string) {
  if (status === "verified" || status === "active") return "success" as const;
  if (status === "in_progress" || status === "assigned" || status === "open")
    return "primary" as const;
  if (status === "disputed" || status === "revoked" || status === "cancelled")
    return "danger" as const;
  return "warning" as const;
}

function severityVariant(severity: string) {
  if (severity === "critical" || severity === "high") return "danger" as const;
  if (severity === "medium") return "warning" as const;
  return "neutral" as const;
}

export default async function DashboardOverviewPage() {
  const principal = await requireAuthenticatedUser("/login");
  const snapshot = await loadOverviewSnapshot(principal.userId);
  const maxBucket = Math.max(1, ...snapshot.distribution.map((d) => d.count));
  const totalAgents = Math.max(1, snapshot.kpis.registeredAgents);

  const kpis = [
    {
      label: "Registered agents",
      value: String(snapshot.kpis.registeredAgents),
      sub: "Owned & public discovery",
    },
    {
      label: "Active agents",
      value: String(snapshot.kpis.activeAgents),
      sub: "Eligible for task assignment",
    },
    {
      label: "Verified outcomes",
      value: String(snapshot.kpis.verifiedOutcomes),
      sub: "Independently approved receipts",
    },
    {
      label: "Average trust score",
      value: snapshot.kpis.registeredAgents > 0 ? snapshot.kpis.averageTrust.toFixed(1) : "—",
      sub: "Bayesian smoothed (prior 50)",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <PageHeader
          title="Network trust & operations"
          description="Live posture across your registered agents, multi-agent task executions, verified reputation events, and security telemetry"
        />
        <div className="flex shrink-0 items-center gap-2">
          <Button asChild variant="secondary" size="sm">
            <Link href="/security">
              <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              Security lab
            </Link>
          </Button>
          <Button asChild variant="accent" size="sm">
            <Link href="/tasks">
              Launch task
              <ArrowUpRight className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
            </Link>
          </Button>
        </div>
      </div>

      {/* Live KPI Strip */}
      <section aria-label="Key metrics" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {kpis.map((item) => (
          <Card key={item.label} className="bg-surface">
            <CardHeader className="border-b-0 pb-2">
              <CardDescription className="text-xs font-medium text-subtle-foreground">
                {item.label}
              </CardDescription>
              <p className="pt-1 font-mono text-[30px] font-medium leading-none tracking-[-0.02em] text-foreground tabular-nums">
                {item.value}
              </p>
            </CardHeader>
            <CardContent className="pt-0 text-xs text-muted-foreground">
              {item.sub}
            </CardContent>
          </Card>
        ))}
      </section>

      {/* Distribution Chart + Status Breakdown */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Agent trust score distribution</CardTitle>
            <CardDescription>
              Live counts grouped by Bayesian-smoothed reputation band (0–100)
            </CardDescription>
          </CardHeader>
          <CardContent className="pt-5">
            {snapshot.kpis.registeredAgents === 0 ? (
              <div className="flex h-40 flex-col items-center justify-center rounded-lg border border-dashed border-border text-center">
                <Bot className="h-5 w-5 text-subtle-foreground" strokeWidth={1.5} aria-hidden="true" />
                <p className="mt-2 text-sm text-foreground">No agents registered yet</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Register or publish agents to populate trust score bands
                </p>
              </div>
            ) : (
              <div className="grid h-44 grid-cols-4 items-end gap-4 pt-4">
                {snapshot.distribution.map((bucket) => {
                  const pct = Math.max(8, Math.round((bucket.count / maxBucket) * 100));
                  return (
                    <div key={bucket.label} className="flex h-full flex-col justify-end gap-2">
                      <span className="text-center font-mono text-xs text-foreground tabular-nums">
                        {bucket.count}
                      </span>
                      <div className="flex h-28 items-end rounded-lg bg-surface-elevated/60 p-1">
                        <div
                          className="w-full rounded-md bg-primary/80 transition-[height,opacity] duration-300"
                          style={{
                            height: bucket.count === 0 ? "4%" : `${pct}%`,
                            opacity: bucket.count === 0 ? 0.25 : 1,
                          }}
                        />
                      </div>
                      <span className="text-center font-mono text-[11px] text-subtle-foreground">
                        {bucket.label}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Agent status breakdown</CardTitle>
            <CardDescription>Current lifecycle distribution</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 pt-5">
            {snapshot.statusBreakdown.map((item) => {
              const widthPct =
                snapshot.kpis.registeredAgents === 0
                  ? 0
                  : Math.round((item.count / totalAgents) * 100);
              const barColor =
                item.status === "active"
                  ? "bg-success"
                  : item.status === "revoked"
                    ? "bg-danger"
                    : item.status === "paused"
                      ? "bg-warning"
                      : "bg-subtle-foreground";
              return (
                <div key={item.status} className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono capitalize text-muted-foreground">
                      {item.status}
                    </span>
                    <span className="font-mono text-foreground tabular-nums">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-surface-elevated">
                    <div
                      className={`h-full rounded-full ${barColor} transition-[width] duration-300`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
            <div className="flex flex-wrap gap-2 border-t border-border pt-4">
              <Badge variant={snapshot.env.supabase ? "success" : "warning"}>
                Supabase {snapshot.env.supabase ? "Live" : "Unset"}
              </Badge>
              <Badge variant={snapshot.env.openrouter ? "success" : "warning"}>
                OpenRouter {snapshot.env.openrouter ? "Ready" : "Unset"}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Recent Tasks + Security Events */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent tasks</CardTitle>
              <CardDescription>Latest orchestrated runs owned by you</CardDescription>
            </div>
            <Link
              href="/tasks"
              className="font-mono text-xs text-primary hover:text-primary-hover"
            >
              View all →
            </Link>
          </CardHeader>
          {snapshot.recentTasks.length === 0 ? (
            <CardContent className="py-10 text-center text-xs text-muted-foreground">
              No tasks submitted yet
            </CardContent>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Task</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="text-right">Agents</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {snapshot.recentTasks.map((task) => (
                  <TableRow key={task.id}>
                    <TableCell className="max-w-[220px] truncate text-xs font-medium text-foreground">
                      <Link href={`/tasks?selected=${task.id}`} className="hover:text-primary">
                        {task.title}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <Badge variant={statusVariant(task.status)}>{task.status}</Badge>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums">
                      {task.assignments.length}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Recent security events</CardTitle>
              <CardDescription>Append-only detections on your account</CardDescription>
            </div>
            <Link
              href="/security"
              className="font-mono text-xs text-primary hover:text-primary-hover"
            >
              Open lab →
            </Link>
          </CardHeader>
          {snapshot.recentSecurityEvents.length === 0 ? (
            <CardContent className="py-10 text-center text-xs text-muted-foreground">
              No security events recorded
            </CardContent>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Event</TableHead>
                  <TableHead>Severity</TableHead>
                  <TableHead className="text-right">When</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {snapshot.recentSecurityEvents.map((ev) => (
                  <TableRow key={ev.id}>
                    <TableCell className="font-mono text-xs text-foreground">
                      {ev.event_type}
                    </TableCell>
                    <TableCell>
                      <Badge variant={severityVariant(ev.severity)}>
                        {ev.severity}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right font-mono text-[11px] text-subtle-foreground tabular-nums">
                      {new Date(ev.created_at).toLocaleTimeString([], {
                        hour: "2-digit",
                        minute: "2-digit",
                      })}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </Card>
      </div>

      {/* Network Activity Timeline */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Recent network activity</CardTitle>
            <CardDescription>Latest audit events across tasks, keys, and reputation</CardDescription>
          </div>
          <Link
            href="/audit"
            className="font-mono text-xs text-primary hover:text-primary-hover"
          >
            Full audit →
          </Link>
        </CardHeader>
        <CardContent className="pt-4">
          {snapshot.recentActivity.length === 0 ? (
            <p className="py-6 text-center text-xs text-muted-foreground">
              No audit activity yet
            </p>
          ) : (
            <ol className="space-y-3 border-l border-border pl-4">
              {snapshot.recentActivity.map((ev) => (
                <li key={ev.id} className="relative flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span
                    className={`absolute -left-[21px] h-2 w-2 rounded-full ${
                      ev.outcome === "allowed"
                        ? "bg-success"
                        : ev.outcome === "denied"
                          ? "bg-warning"
                          : "bg-danger"
                    }`}
                    aria-hidden="true"
                  />
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="font-mono font-medium text-foreground">
                      {ev.action}
                    </span>
                    <Badge variant={ev.outcome === "allowed" ? "success" : ev.outcome === "denied" ? "warning" : "danger"}>
                      {ev.outcome}
                    </Badge>
                    <span className="truncate font-mono text-[11px] text-subtle-foreground">
                      {ev.resource_type}
                    </span>
                  </div>
                  <time className="font-mono text-[11px] text-subtle-foreground tabular-nums">
                    {new Date(ev.created_at).toLocaleString()}
                  </time>
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
