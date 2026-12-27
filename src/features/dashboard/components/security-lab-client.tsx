"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import {
  Loader2,
  Repeat,
  ShieldAlert,
  ShieldCheck,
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type {
  DashboardAgentItem,
  DashboardSecurityEvent,
  DashboardTaskItem,
} from "@/features/dashboard/queries";

interface LabResult {
  attack: string;
  blocked: boolean;
  status: number;
  first_status?: number;
  code: string;
  summary: string;
}

interface SecurityLabClientProps {
  agents: DashboardAgentItem[];
  tasks: DashboardTaskItem[];
  securityEvents: DashboardSecurityEvent[];
}

export function SecurityLabClient({
  agents,
  tasks,
  securityEvents,
}: SecurityLabClientProps) {
  const router = useRouter();
  const eligibleAgents = agents.filter(
    (a) => a.is_owner && a.status === "active" && a.active_key_id !== null
  );
  const activeTasks = tasks.filter((t) =>
    ["open", "assigned", "in_progress"].includes(t.status)
  );

  // Attack A state
  const [impTaskId, setImpTaskId] = useState(activeTasks[0]?.id ?? "");
  const [impAgentId, setImpAgentId] = useState(eligibleAgents[0]?.id ?? "");
  const [impLoading, setImpLoading] = useState(false);
  const [impResult, setImpResult] = useState<LabResult | null>(null);

  // Attack B state
  const [repTaskId, setRepTaskId] = useState(activeTasks[0]?.id ?? "");
  const [repAgentId, setRepAgentId] = useState(eligibleAgents[0]?.id ?? "");
  const [repPayload, setRepPayload] = useState("");
  const [repLoading, setRepLoading] = useState(false);
  const [repResult, setRepResult] = useState<LabResult | null>(null);

  // Attack C state
  const [targetTaskId, setTargetTaskId] = useState("");
  const [unauthLoading, setUnauthLoading] = useState(false);
  const [unauthResult, setUnauthResult] = useState<LabResult | null>(null);

  async function runImpersonation() {
    const agent = eligibleAgents.find((a) => a.id === impAgentId);
    if (!agent || !agent.active_key_id || !agent.active_key_version || !impTaskId) {
      setImpResult({
        attack: "impersonation",
        blocked: false,
        status: 400,
        code: "MISSING_FIXTURE",
        summary: "Select an active task and an owned agent with an active Ed25519 key.",
      });
      return;
    }
    setImpLoading(true);
    setImpResult(null);
    try {
      const res = await fetch("/api/security-lab", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          attack: "impersonation",
          task_id: impTaskId,
          agent_id: agent.id,
          key_id: agent.active_key_id,
          key_version: agent.active_key_version,
        }),
      });
      const json = await res.json();
      setImpResult(
        res.ok
          ? (json as LabResult)
          : {
              attack: "impersonation",
              blocked: false,
              status: res.status,
              code: json?.error?.code ?? "ERROR",
              summary: json?.error?.message ?? "Request failed",
            }
      );
      router.refresh();
    } finally {
      setImpLoading(false);
    }
  }

  async function runReplay() {
    let parsed: unknown;
    try {
      parsed = JSON.parse(repPayload);
    } catch {
      setRepResult({
        attack: "replay",
        blocked: false,
        status: 400,
        code: "INVALID_JSON",
        summary: "Paste a valid signed message JSON payload (signed client-side; no private key sent).",
      });
      return;
    }
    setRepLoading(true);
    setRepResult(null);
    try {
      const res = await fetch("/api/security-lab", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          attack: "replay",
          task_id: repTaskId,
          agent_id: repAgentId,
          signed_message: parsed,
        }),
      });
      const json = await res.json();
      setRepResult(
        res.ok
          ? (json as LabResult)
          : {
              attack: "replay",
              blocked: false,
              status: res.status,
              code: json?.error?.code ?? "ERROR",
              summary: json?.error?.message ?? "Request failed",
            }
      );
      router.refresh();
    } finally {
      setRepLoading(false);
    }
  }

  async function runUnauthorized() {
    if (!targetTaskId.trim()) return;
    setUnauthLoading(true);
    setUnauthResult(null);
    try {
      const res = await fetch("/api/security-lab", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          attack: "unauthorized_task_access",
          target_task_id: targetTaskId.trim(),
        }),
      });
      const json = await res.json();
      setUnauthResult(
        res.ok
          ? (json as LabResult)
          : {
              attack: "unauthorized_task_access",
              blocked: false,
              status: res.status,
              code: json?.error?.code ?? "ERROR",
              summary: json?.error?.message ?? "Request failed",
            }
      );
      router.refresh();
    } finally {
      setUnauthLoading(false);
    }
  }

  const renderResult = (res: LabResult | null) => {
    if (!res) return null;
    return (
      <div
        className={`rounded-lg border p-3 text-xs ${
          res.blocked
            ? "border-success/35 bg-success-muted text-foreground"
            : "border-warning/35 bg-warning-muted text-foreground"
        }`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={res.blocked ? "success" : "warning"}>
            {res.blocked ? "Attack Blocked" : "Check Result"}
          </Badge>
          {res.first_status && (
            <Badge variant="primary">1st: HTTP {res.first_status}</Badge>
          )}
          <Badge variant="neutral">
            {res.first_status ? "2nd: " : ""}HTTP {res.status} ({res.code})
          </Badge>
        </div>
        <p className="mt-2 text-muted-foreground">{res.summary}</p>
      </div>
    );
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Attack A */}
        <Card className="flex flex-col bg-surface">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm">A. Agent impersonation</CardTitle>
              <Badge variant="warning">Medium</Badge>
            </div>
            <CardDescription>
              Signs a real task message with an ephemeral forged Ed25519 key and submits it to the verification layer
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-3 pt-4">
            <div className="space-y-2.5">
              <div className="space-y-1">
                <Label htmlFor="imp-task">Active Task ID</Label>
                <Input
                  id="imp-task"
                  value={impTaskId}
                  onChange={(e) => setImpTaskId(e.target.value)}
                  placeholder="Task UUID"
                  className="font-mono text-xs"
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="imp-agent">Owned Agent (active key)</Label>
                <select
                  id="imp-agent"
                  value={impAgentId}
                  onChange={(e) => setImpAgentId(e.target.value)}
                  className="h-9 w-full rounded-lg border border-border-strong bg-background px-2.5 font-mono text-xs text-foreground"
                >
                  {eligibleAgents.length === 0 && (
                    <option value="">No active-key agent</option>
                  )}
                  {eligibleAgents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.display_name} ({a.active_key_id})
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="space-y-3">
              {renderResult(impResult)}
              <Button
                className="w-full"
                variant="secondary"
                disabled={impLoading}
                onClick={runImpersonation}
              >
                {impLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                Run Impersonation Demo
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Attack B */}
        <Card className="flex flex-col bg-surface">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm">B. Replay attack</CardTitle>
              <Badge variant="danger">High</Badge>
            </div>
            <CardDescription>
              Submits a pre-signed canonical message twice. First succeeds (201), identical replay fails (409)
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-3 pt-4">
            <div className="space-y-2.5">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="space-y-1">
                  <Label htmlFor="rep-task">Task ID</Label>
                  <Input
                    id="rep-task"
                    value={repTaskId}
                    onChange={(e) => setRepTaskId(e.target.value)}
                    placeholder="UUID"
                    className="font-mono text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="rep-agent">Agent ID</Label>
                  <Input
                    id="rep-agent"
                    value={repAgentId}
                    onChange={(e) => setRepAgentId(e.target.value)}
                    placeholder="UUID"
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              <div className="space-y-1">
                <Label htmlFor="rep-json">Signed Message JSON</Label>
                <textarea
                  id="rep-json"
                  rows={3}
                  value={repPayload}
                  onChange={(e) => setRepPayload(e.target.value)}
                  placeholder='{"key_id":"...","key_version":1,...}'
                  className="w-full rounded-lg border border-border-strong bg-background px-2.5 py-2 font-mono text-[11px] text-foreground placeholder:text-subtle-foreground"
                />
              </div>
            </div>
            <div className="space-y-3">
              {renderResult(repResult)}
              <Button
                className="w-full"
                variant="secondary"
                disabled={repLoading}
                onClick={runReplay}
              >
                {repLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <Repeat className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                Run Replay Demo
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Attack C */}
        <Card className="flex flex-col bg-surface">
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="text-sm">C. Unauthorized task access</CardTitle>
              <Badge variant="danger">High</Badge>
            </div>
            <CardDescription>
              Attempts to execute another user&apos;s task ID under your verified session against server-side authorization
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-1 flex-col justify-between gap-3 pt-4">
            <div className="space-y-1">
              <Label htmlFor="target-task">Target Task UUID</Label>
              <Input
                id="target-task"
                value={targetTaskId}
                onChange={(e) => setTargetTaskId(e.target.value)}
                placeholder="Paste another user's task UUID"
                className="font-mono text-xs"
              />
              <p className="pt-1 text-[11px] text-subtle-foreground">
                Tip: test with a non-existent or cross-owner UUID to observe 404/403 enforcement.
              </p>
            </div>
            <div className="space-y-3">
              {renderResult(unauthResult)}
              <Button
                className="w-full"
                variant="secondary"
                disabled={unauthLoading || !targetTaskId.trim()}
                onClick={runUnauthorized}
              >
                {unauthLoading ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                )}
                Run Access Check
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Live security events table */}
      <Card>
        <CardHeader>
          <CardTitle>Recorded Security Events</CardTitle>
          <CardDescription>
            Live append-only detections from PostgreSQL `public.security_events`.
          </CardDescription>
        </CardHeader>
        {securityEvents.length === 0 ? (
          <CardContent className="py-12 text-center text-xs text-muted-foreground">
            No security events recorded for your account yet. Run a demonstration above.
          </CardContent>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Timestamp</TableHead>
                <TableHead>Event Type</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>Summary</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {securityEvents.map((ev) => (
                <TableRow key={ev.id}>
                  <TableCell className="whitespace-nowrap font-mono text-[11px] text-subtle-foreground tabular-nums">
                    {new Date(ev.created_at).toLocaleString()}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-foreground">
                    {ev.event_type}
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant={
                        ev.severity === "critical" || ev.severity === "high"
                          ? "danger"
                          : ev.severity === "medium"
                            ? "warning"
                            : "neutral"
                      }
                    >
                      {ev.severity}
                    </Badge>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">
                    {ev.summary}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Card>
    </div>
  );
}
