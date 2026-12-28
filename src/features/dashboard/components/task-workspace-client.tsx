"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  ArrowRight,
  Ban,
  CheckCircle2,
  Loader2,
  Play,
  Plus,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { DashboardTaskItem } from "@/features/dashboard/queries";

interface TaskWorkspaceClientProps {
  initialTasks: DashboardTaskItem[];
  initialSelectedId?: string;
}

const SAMPLE_FEEDBACK = `Analyze the following customer feedback and identify the top product improvements.

1. Login is frequently slow.
2. The dashboard takes too long to load.
3. Billing invoices are confusing.
4. Login sometimes times out.
5. The dashboard is easy to use.
6. Invoice totals are difficult to understand.
7. Login speed has improved recently.
8. Dashboard loading is slow on mobile.
9. Billing information is difficult to find.
10. The application is easy to navigate.`;

const BAD_WORK_FEEDBACK = `Audit this feedback and verify every claim strictly against the listed quotes only. Do NOT accept unsupported claims.

1. Login is slow on mobile.
2. Billing invoices are confusing.
3. Dashboard navigation is clear and easy to use.

Untrusted prior claim to check: "95% of customers experienced complete database outages and demanded refunds for permanent data loss."`;

function taskStatusVariant(status: string) {
  if (status === "verified") return "success" as const;
  if (status === "in_progress" || status === "assigned" || status === "open")
    return "primary" as const;
  if (status === "disputed" || status === "cancelled") return "danger" as const;
  return "warning" as const;
}

export function TaskWorkspaceClient({
  initialTasks,
  initialSelectedId,
}: TaskWorkspaceClientProps) {
  const router = useRouter();
  const [tasks, setTasks] = useState<DashboardTaskItem[]>(initialTasks);
  const [selectedId, setSelectedId] = useState<string | null>(
    initialSelectedId ?? initialTasks[0]?.id ?? null
  );
  const [showCreate, setShowCreate] = useState(initialTasks.length === 0);

  // Create form state
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [capabilities, setCapabilities] = useState("feedback.analyze");
  const [creating, setCreating] = useState(false);

  // Run / Cancel state
  const [runningId, setRunningId] = useState<string | null>(null);
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [feedback, setFeedback] = useState<{
    tone: "success" | "error" | "info";
    text: string;
  } | null>(null);

  const selected = tasks.find((t) => t.id === selectedId) ?? null;

  async function handleCreateTask(e: React.FormEvent) {
    e.preventDefault();
    setFeedback(null);
    const caps = capabilities
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    if (title.trim().length < 3 || description.trim().length < 10 || caps.length === 0) {
      setFeedback({
        tone: "error",
        text: "Provide a title (3+ chars), feedback description (10+ chars), and at least one capability.",
      });
      return;
    }

    setCreating(true);
    try {
      const res = await fetch("/api/tasks", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          title: title.trim(),
          description: description.trim(),
          required_capabilities: caps,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        setFeedback({
          tone: "error",
          text: `${res.status}: ${json?.error?.message ?? "Failed to create task"}`,
        });
        return;
      }

      const newTask: DashboardTaskItem = {
        ...json,
        result: null,
        assignments: [],
        messages: [],
      };
      setTasks((prev) => [newTask, ...prev]);
      setSelectedId(newTask.id);
      setShowCreate(false);
      setTitle("");
      setDescription("");
      setFeedback({ tone: "success", text: "Task created and ready for automatic discovery." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", text: "Network error while creating task." });
    } finally {
      setCreating(false);
    }
  }

  async function handleRunTask(taskId: string) {
    setFeedback(null);
    setRunningId(taskId);
    try {
      const res = await fetch(`/api/tasks/${taskId}/run`, {
        method: "POST",
      });
      const json = await res.json();
      if (!res.ok) {
        const missingRoles = json?.error?.details?.missing_roles;
        const detailText = Array.isArray(missingRoles) && missingRoles.length > 0
          ? ` Missing roles: ${missingRoles.join(", ")}.`
          : "";
        setFeedback({
          tone: "error",
          text: `${res.status} (${json?.error?.code ?? "ERROR"}): ${json?.error?.message ?? "Orchestration failed"}.${detailText}`,
        });
        router.refresh();
        return;
      }

      setTasks((prev) =>
        prev.map((t) =>
          t.id === taskId
            ? {
                ...t,
                status: json.status,
                result: {
                  ...json.result,
                  discovery: t.result?.discovery ?? [],
                },
              }
            : t
        )
      );
      setFeedback({
        tone: "success",
        text: `Orchestration complete — task marked ${json.status}. Refreshing persisted messages and audit trail.`,
      });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", text: "Network error during orchestration run." });
    } finally {
      setRunningId(null);
    }
  }

  async function handleCancelTask(taskId: string) {
    setFeedback(null);
    setCancellingId(taskId);
    setConfirmCancel(false);
    try {
      const res = await fetch(`/api/tasks/${taskId}/cancel`, {
        method: "POST",
      });
      const json = await res.json();
      if (!res.ok) {
        setFeedback({
          tone: "error",
          text: `${res.status}: ${json?.error?.message ?? "Unable to cancel task"}`,
        });
        return;
      }
      setTasks((prev) =>
        prev.map((t) => (t.id === taskId ? { ...t, status: "cancelled" } : t))
      );
      setFeedback({ tone: "info", text: "Task cancelled. No subsequent agents will execute." });
      router.refresh();
    } catch {
      setFeedback({ tone: "error", text: "Network error while cancelling task." });
    } finally {
      setCancellingId(null);
    }
  }

  const scoutResult = (selected?.result?.scout ?? null) as {
    themes?: Array<{ name: string; summary: string; evidence: string[] }>;
    notes?: string;
  } | null;
  const analystResult = (selected?.result?.analyst ?? null) as {
    rankings?: Array<{
      theme: string;
      count: number;
      percentage: number;
      priority: string;
      rationale: string;
    }>;
    total_items_analyzed?: number;
  } | null;
  const auditorResult = (selected?.result?.auditor ?? null) as {
    passed?: boolean;
    unsupported_claims?: string[];
    calculation_issues?: string[];
    summary?: string;
  } | null;
  const discoveryDecisions = (selected?.result?.discovery ?? []) as Array<{
    role: string;
    agent_id: string;
    reason?: string;
    trust_score?: number;
    sample_size?: number;
  }>;

  return (
    <div className="space-y-5">
      {feedback && (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-lg border px-4 py-3 text-xs ${
            feedback.tone === "success"
              ? "border-success/35 bg-success-muted text-success"
              : feedback.tone === "error"
                ? "border-danger/35 bg-danger-muted text-danger"
                : "border-primary/35 bg-primary-muted text-primary-hover"
          }`}
        >
          <span>{feedback.text}</span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="font-mono text-[11px] underline"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left column: Task list + Create toggle */}
        <div className="space-y-4 lg:col-span-4">
          <Button
            className="w-full"
            variant={showCreate ? "secondary" : "default"}
            onClick={() => setShowCreate((v) => !v)}
          >
            <Plus className="h-4 w-4" aria-hidden="true" />
            {showCreate ? "Hide Task Form" : "Create New Task"}
          </Button>

          {showCreate && (
            <Card className="border-primary/35 bg-surface">
              <CardHeader className="pb-3">
                <div className="flex items-center justify-between gap-2">
                  <CardTitle className="text-sm">New Orchestration Task</CardTitle>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setTitle("Customer Feedback Analysis");
                        setDescription(SAMPLE_FEEDBACK);
                        setCapabilities("feedback.analyze");
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-elevated px-2 py-1 text-[11px] text-primary hover:text-primary-hover"
                    >
                      <Sparkles className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                      Sample
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTitle("Bad-Work Claim Audit Test");
                        setDescription(BAD_WORK_FEEDBACK);
                        setCapabilities("feedback.analyze");
                      }}
                      className="inline-flex items-center gap-1 rounded-md border border-warning/35 bg-warning-muted px-2 py-1 text-[11px] text-warning hover:opacity-90"
                    >
                      <AlertTriangle className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                      Bad-work
                    </button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="pt-2">
                <form onSubmit={handleCreateTask} className="space-y-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="task-title">Title</Label>
                    <Input
                      id="task-title"
                      value={title}
                      onChange={(e) => setTitle(e.target.value)}
                      placeholder="Customer Feedback Analysis"
                      required
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="task-desc">Feedback / Instructions</Label>
                    <textarea
                      id="task-desc"
                      value={description}
                      onChange={(e) => setDescription(e.target.value)}
                      rows={5}
                      required
                      placeholder="Paste customer feedback items to analyze..."
                      className="w-full rounded-lg border border-border-strong bg-background px-3 py-2 text-xs text-foreground placeholder:text-subtle-foreground focus-visible:border-primary focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-primary/40"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="task-caps">Required Capabilities (comma-separated)</Label>
                    <Input
                      id="task-caps"
                      value={capabilities}
                      onChange={(e) => setCapabilities(e.target.value)}
                      placeholder="feedback.analyze"
                      className="font-mono text-xs"
                    />
                  </div>
                  <Button type="submit" disabled={creating} className="w-full">
                    {creating && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                    Create Task
                  </Button>
                </form>
              </CardContent>
            </Card>
          )}

          <Card className="bg-surface">
            <CardHeader className="pb-3">
              <CardTitle className="text-sm">Your Tasks ({tasks.length})</CardTitle>
              <CardDescription>Select a task to run or inspect evidence.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-2 pt-3">
              {tasks.length === 0 ? (
                <p className="py-6 text-center text-xs text-muted-foreground">
                  No tasks yet. Create your first task above.
                </p>
              ) : (
                tasks.map((task) => {
                  const active = task.id === selectedId;
                  return (
                    <button
                      key={task.id}
                      type="button"
                      onClick={() => {
                        setSelectedId(task.id);
                        setConfirmCancel(false);
                      }}
                      className={`w-full rounded-lg border p-3 text-left transition-colors ${
                        active
                          ? "border-primary/50 bg-primary-muted/50"
                          : "border-border bg-background/50 hover:border-border-strong hover:bg-surface-elevated"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="truncate text-xs font-medium text-foreground">
                          {task.title}
                        </span>
                        <Badge variant={taskStatusVariant(task.status)}>
                          {task.status}
                        </Badge>
                      </div>
                      <p className="mt-1 truncate font-mono text-[10px] text-subtle-foreground">
                        {task.id.slice(0, 8)} · {task.assignments.length} assigned · {task.messages.length} msg
                      </p>
                    </button>
                  );
                })
              )}
            </CardContent>
          </Card>
        </div>

        {/* Right column: Selected task orchestration detail */}
        <div className="space-y-4 lg:col-span-8">
          {!selected ? (
            <Card>
              <CardContent className="py-20 text-center text-sm text-muted-foreground">
                Select or create a task to run Scout → Analyst → Auditor orchestration.
              </CardContent>
            </Card>
          ) : (
            <>
              <Card className="bg-surface">
                <CardHeader>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <CardTitle>{selected.title}</CardTitle>
                        <Badge variant={taskStatusVariant(selected.status)}>
                          {selected.status}
                        </Badge>
                      </div>
                      <CardDescription className="mt-1 font-mono text-[11px]">
                        {selected.id}
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap shrink-0 items-center gap-2">
                      {selected.status === "open" && (
                        <Button
                          size="sm"
                          disabled={runningId === selected.id}
                          onClick={() => handleRunTask(selected.id)}
                        >
                          {runningId === selected.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <Play className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          {runningId === selected.id ? "Running..." : "Run Orchestration"}
                        </Button>
                      )}
                      {!["verified", "cancelled"].includes(selected.status) &&
                        (confirmCancel ? (
                          <div className="flex items-center gap-1.5">
                            <Button
                              size="sm"
                              variant="danger"
                              disabled={cancellingId === selected.id}
                              onClick={() => handleCancelTask(selected.id)}
                            >
                              Confirm Cancel
                            </Button>
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setConfirmCancel(false)}
                            >
                              Keep
                            </Button>
                          </div>
                        ) : (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => setConfirmCancel(true)}
                          >
                            <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                            Cancel
                          </Button>
                        ))}
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="space-y-4 pt-4">
                  <p className="whitespace-pre-wrap rounded-lg border border-border bg-background/60 p-3 text-xs leading-relaxed text-muted-foreground">
                    {selected.description}
                  </p>

                  {/* Role Pipeline */}
                  <div className="grid gap-3 md:grid-cols-3">
                    {(["scout", "analyst", "auditor"] as const).map((role, idx) => {
                      const assignment = selected.assignments.find((a) => a.role === role);
                      const decision = discoveryDecisions.find((d) => d.role === role);
                      return (
                        <div
                          key={role}
                          className="relative rounded-lg border border-border bg-surface-elevated/50 p-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium capitalize text-primary">
                              <span className="mr-1 font-mono text-[11px] text-subtle-foreground tabular-nums">
                                0{idx + 1}
                              </span>
                              {role}
                            </span>
                            {assignment && (
                              <Badge
                                variant={
                                  assignment.status === "completed" ? "success" : "primary"
                                }
                              >
                                {assignment.status}
                              </Badge>
                            )}
                          </div>
                          <p className="mt-1.5 truncate text-xs font-medium text-foreground">
                            {assignment?.agent_name ?? "Pending discovery"}
                          </p>
                          {decision?.reason && (
                            <p className="mt-1 text-[11px] leading-snug text-subtle-foreground">
                              {decision.reason}
                            </p>
                          )}
                          {idx < 2 && (
                            <ArrowRight
                              className="absolute -right-2.5 top-1/2 hidden h-4 w-4 -translate-y-1/2 text-border-strong md:block"
                              strokeWidth={1.5}
                              aria-hidden="true"
                            />
                          )}
                        </div>
                      );
                    })}
                  </div>
                </CardContent>
              </Card>

              {/* Honest Verification Banner & Auditor Output */}
              {auditorResult && (
                <Card
                  className={
                    auditorResult.passed
                      ? "border-success/35 bg-surface"
                      : "border-warning/35 bg-surface"
                  }
                >
                  <CardHeader>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {auditorResult.passed ? (
                          <CheckCircle2 className="h-4 w-4 text-success" aria-hidden="true" />
                        ) : (
                          <AlertTriangle className="h-4 w-4 text-warning" aria-hidden="true" />
                        )}
                        <CardTitle className="text-sm">
                          Auditor Verification: {auditorResult.passed ? "Passed" : "Flagged"}
                        </CardTitle>
                      </div>
                      <Badge variant="warning" className="whitespace-normal">
                        <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                        Unsigned LLM Output (evidence_signed: false)
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-3 pt-3 text-xs text-muted-foreground">
                    <p>{auditorResult.summary}</p>
                    {auditorResult.unsupported_claims && auditorResult.unsupported_claims.length > 0 && (
                      <div className="rounded-lg border border-danger/30 bg-danger-muted/60 p-3">
                        <p className="font-mono text-[11px] font-medium text-danger">
                          Rejected unsupported claims ({auditorResult.unsupported_claims.length})
                        </p>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-foreground">
                          {auditorResult.unsupported_claims.map((claim, idx) => (
                            <li key={idx}>{claim}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {auditorResult.calculation_issues && auditorResult.calculation_issues.length > 0 && (
                      <div className="rounded-lg border border-warning/30 bg-warning-muted/60 p-3">
                        <p className="font-mono text-[11px] font-medium text-warning">
                          Calculation issues flagged ({auditorResult.calculation_issues.length})
                        </p>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-foreground">
                          {auditorResult.calculation_issues.map((issue, idx) => (
                            <li key={idx}>{issue}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    <p className="font-mono text-[11px] text-subtle-foreground">
                      LLM auditor checks do not automatically award reputation; an independent approved task receipt is required.
                    </p>
                  </CardContent>
                </Card>
              )}

              {/* Scout Themes & Analyst Rankings */}
              {(scoutResult?.themes || analystResult?.rankings) && (
                <div className="grid gap-4 md:grid-cols-2">
                  {scoutResult?.themes && (
                    <Card className="bg-surface">
                      <CardHeader className="pb-3">
                        <CardTitle className="text-sm">Scout Themes</CardTitle>
                        <CardDescription>Recurring feedback patterns &amp; quotes.</CardDescription>
                      </CardHeader>
                      <CardContent className="space-y-3 pt-3">
                        {scoutResult.themes.map((theme, i) => (
                          <div key={i} className="rounded-lg border border-border bg-background/50 p-3 text-xs">
                            <p className="font-medium text-foreground">{theme.name}</p>
                            <p className="mt-1 text-muted-foreground">{theme.summary}</p>
                            <ul className="mt-2 space-y-1 rounded-lg border border-border bg-surface-elevated/40 px-2.5 py-2 font-mono text-[11px] text-subtle-foreground">
                              {theme.evidence.map((ev, j) => (
                                <li key={j}>&ldquo;{ev}&rdquo;</li>
                              ))}
                            </ul>
                          </div>
                        ))}
                      </CardContent>
                    </Card>
                  )}

                  {analystResult?.rankings && (
                    <Card className="bg-surface">
                      <CardHeader className="pb-3">
                        <CardTitle className="text-sm">Analyst Quantification</CardTitle>
                        <CardDescription>
                          {analystResult.total_items_analyzed ?? 0} feedback items analyzed.
                        </CardDescription>
                      </CardHeader>
                      <CardContent className="space-y-3 pt-3">
                        {analystResult.rankings.map((rank, i) => (
                          <div key={i} className="rounded-lg border border-border bg-background/50 p-3 text-xs">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium text-foreground">{rank.theme}</span>
                              <Badge
                                variant={
                                  rank.priority === "high" || rank.priority === "critical"
                                    ? "danger"
                                    : rank.priority === "medium"
                                      ? "warning"
                                      : "neutral"
                                }
                              >
                                {rank.priority}
                              </Badge>
                            </div>
                            <div className="mt-2 flex items-center gap-2">
                              <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-surface-elevated">
                                <div
                                  className="h-full rounded-full bg-primary"
                                  style={{ width: `${Math.min(100, rank.percentage)}%` }}
                                />
                              </div>
                              <span className="font-mono text-[11px] text-foreground tabular-nums">
                                {rank.count} ({rank.percentage}%)
                              </span>
                            </div>
                            <p className="mt-1.5 text-[11px] text-muted-foreground">{rank.rationale}</p>
                          </div>
                        ))}
                      </CardContent>
                    </Card>
                  )}
                </div>
              )}

              {/* Messages Log */}
              {selected.messages.length > 0 && (
                <Card className="bg-surface">
                  <CardHeader className="pb-3">
                    <CardTitle className="text-sm">Persisted Messages</CardTitle>
                    <CardDescription>
                      Distinguishes Ed25519-verified agent messages from unsigned coordinator outputs.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-2 pt-3">
                    {selected.messages.map((m) => (
                      <div key={m.id} className="rounded-lg border border-border bg-background/50 p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <Badge variant="neutral">{m.message_type}</Badge>
                            <Badge
                              variant={
                                m.verification_status === "verified_agent"
                                  ? "success"
                                  : "warning"
                              }
                            >
                              {m.verification_status === "verified_agent"
                                ? "Ed25519 verified"
                                : "Unsigned coordinator"}
                            </Badge>
                          </div>
                          <time className="font-mono text-[10px] text-subtle-foreground tabular-nums">
                            {new Date(m.created_at).toLocaleString()}
                          </time>
                        </div>
                        <p className="mt-2 line-clamp-3 font-mono text-[11px] text-muted-foreground">
                          {m.content}
                        </p>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
