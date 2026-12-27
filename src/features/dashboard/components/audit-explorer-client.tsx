"use client";

import { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, ScrollText } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { DashboardAuditEvent } from "@/features/dashboard/queries";

interface AuditExplorerClientProps {
  events: DashboardAuditEvent[];
}

export function AuditExplorerClient({ events }: AuditExplorerClientProps) {
  const [eventFilter, setEventFilter] = useState("all");
  const [taskFilter, setTaskFilter] = useState("");
  const [agentFilter, setAgentFilter] = useState("");
  const [fromDate, setFromDate] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const eventTypes = useMemo(() => {
    return [...new Set(events.map((e) => e.action))].sort();
  }, [events]);

  const filtered = useMemo(() => {
    const tf = taskFilter.trim().toLowerCase();
    const af = agentFilter.trim().toLowerCase();
    const fromMs = fromDate ? Date.parse(fromDate) : null;

    return events.filter((e) => {
      if (eventFilter !== "all" && e.action !== eventFilter) return false;
      if (tf) {
        const resId = (e.resource_id ?? "").toLowerCase();
        const metaTask = String(e.metadata.task_id ?? "").toLowerCase();
        if (!resId.includes(tf) && !metaTask.includes(tf)) return false;
      }
      if (af) {
        const agentId = (e.actor_agent_id ?? "").toLowerCase();
        if (!agentId.includes(af)) return false;
      }
      if (fromMs && !Number.isNaN(fromMs) && Date.parse(e.created_at) < fromMs) {
        return false;
      }
      return true;
    });
  }, [events, eventFilter, taskFilter, agentFilter, fromDate]);

  return (
    <div className="space-y-5">
      <Card className="bg-surface">
        <CardContent className="grid gap-3 py-4 sm:grid-cols-2 lg:grid-cols-4">
          <select
            value={eventFilter}
            onChange={(e) => setEventFilter(e.target.value)}
            aria-label="Filter by event type"
            className="h-9 rounded-lg border border-border-strong bg-background px-2.5 font-mono text-xs text-foreground"
          >
            <option value="all">All event types</option>
            {eventTypes.map((type) => (
              <option key={type} value={type}>
                {type}
              </option>
            ))}
          </select>

          <Input
            value={taskFilter}
            onChange={(e) => setTaskFilter(e.target.value)}
            placeholder="Filter by task ID..."
            aria-label="Filter by task ID"
            className="font-mono text-xs"
          />

          <Input
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            placeholder="Filter by agent ID..."
            aria-label="Filter by agent ID"
            className="font-mono text-xs"
          />

          <Input
            type="date"
            value={fromDate}
            onChange={(e) => setFromDate(e.target.value)}
            aria-label="Filter from date"
            className="font-mono text-xs"
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Audit events ({filtered.length})</CardTitle>
          <CardDescription>
            Chronological, append-only record scoped strictly to your verified account
          </CardDescription>
        </CardHeader>
        {filtered.length === 0 ? (
          <CardContent className="flex flex-col items-center justify-center py-14 text-center">
            <ScrollText className="h-6 w-6 text-subtle-foreground" strokeWidth={1.5} aria-hidden="true" />
            <p className="mt-2 text-sm text-foreground">No matching audit events</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {events.length === 0
                ? "Actions across tasks, keys, messages, and reputation appear here automatically"
                : "Adjust filters above to inspect more records"}
            </p>
          </CardContent>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8" />
                <TableHead>Timestamp</TableHead>
                <TableHead>Event</TableHead>
                <TableHead>Outcome</TableHead>
                <TableHead>Resource</TableHead>
                <TableHead>Request ID</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((ev) => {
                const isOpen = expandedId === ev.id;
                return (
                  <TableRow
                    key={ev.id}
                    tabIndex={0}
                    role="button"
                    aria-expanded={isOpen}
                    className="cursor-pointer hover:bg-surface-elevated/50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-primary"
                    onClick={() => setExpandedId(isOpen ? null : ev.id)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setExpandedId(isOpen ? null : ev.id);
                      }
                    }}
                  >
                    <TableCell className="pr-0">
                      {isOpen ? (
                        <ChevronDown className="h-3.5 w-3.5 text-subtle-foreground" strokeWidth={1.5} aria-hidden="true" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 text-subtle-foreground" strokeWidth={1.5} aria-hidden="true" />
                      )}
                    </TableCell>
                    <TableCell className="whitespace-nowrap font-mono text-[11px] text-subtle-foreground tabular-nums">
                      {new Date(ev.created_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-foreground">
                      {ev.action}
                      {isOpen && (
                        <pre className="mt-2 max-w-[min(420px,70vw)] overflow-x-auto rounded-lg border border-border bg-background p-2.5 font-mono text-[11px] text-muted-foreground">
                          {JSON.stringify(ev.metadata, null, 2)}
                        </pre>
                      )}
                    </TableCell>
                    <TableCell>
                      <Badge
                        variant={
                          ev.outcome === "allowed"
                            ? "success"
                            : ev.outcome === "denied"
                              ? "warning"
                              : "danger"
                        }
                      >
                        {ev.outcome}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[11px] text-muted-foreground">
                      {ev.resource_type}
                      {ev.resource_id ? `:${ev.resource_id.slice(0, 8)}` : ""}
                    </TableCell>
                    <TableCell className="font-mono text-[11px] text-subtle-foreground">
                      {ev.request_id ? ev.request_id.slice(0, 12) : "—"}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </Card>
    </div>
  );
}
