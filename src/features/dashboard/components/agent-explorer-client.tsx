"use client";

import { useMemo, useState } from "react";
import {
  Bot,
  KeyRound,
  Search,
  ShieldCheck,
  X,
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
import type { DashboardAgentItem } from "@/features/dashboard/queries";
import type { AgentProfileResponse } from "@/features/trust/reputation";

interface AgentExplorerClientProps {
  agents: DashboardAgentItem[];
}

function statusVariant(status: string) {
  if (status === "active") return "success" as const;
  if (status === "revoked") return "danger" as const;
  if (status === "paused") return "warning" as const;
  return "neutral" as const;
}

function confidenceVariant(c: string) {
  if (c === "high") return "success" as const;
  if (c === "medium") return "primary" as const;
  if (c === "low") return "warning" as const;
  return "neutral" as const;
}

export function AgentExplorerClient({ agents }: AgentExplorerClientProps) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [capabilityFilter, setCapabilityFilter] = useState<string>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [profile, setProfile] = useState<AgentProfileResponse | null>(null);
  const [loadingProfile, setLoadingProfile] = useState(false);
  const [profileError, setProfileError] = useState<string | null>(null);

  const allCapabilities = useMemo(() => {
    const set = new Set<string>();
    for (const a of agents) {
      for (const c of a.capabilities) set.add(c.capability_key);
    }
    return [...set].sort();
  }, [agents]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents.filter((a) => {
      if (statusFilter !== "all" && a.status !== statusFilter) return false;
      if (
        capabilityFilter !== "all" &&
        !a.capabilities.some((c) => c.capability_key === capabilityFilter)
      ) {
        return false;
      }
      if (!q) return true;
      return (
        a.display_name.toLowerCase().includes(q) ||
        a.slug.toLowerCase().includes(q) ||
        a.summary.toLowerCase().includes(q) ||
        a.capabilities.some((c) => c.capability_key.toLowerCase().includes(q))
      );
    });
  }, [agents, query, statusFilter, capabilityFilter]);

  async function openProfile(agentId: string) {
    setSelectedId(agentId);
    setLoadingProfile(true);
    setProfileError(null);
    setProfile(null);
    try {
      const res = await fetch(`/api/agents/${agentId}/profile`, {
        cache: "no-store",
      });
      const json = await res.json();
      if (!res.ok) {
        setProfileError(json?.error?.message ?? "Unable to load agent profile");
        return;
      }
      setProfile(json as AgentProfileResponse);
    } catch {
      setProfileError("Network error while loading profile");
    } finally {
      setLoadingProfile(false);
    }
  }

  return (
    <div className="space-y-5">
      {/* Filters */}
      <Card className="bg-surface">
        <CardContent className="flex flex-col gap-3 py-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="relative flex-1 lg:max-w-sm">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle-foreground"
              strokeWidth={1.5}
              aria-hidden="true"
            />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search agents, slugs, capabilities..."
              aria-label="Search agents"
              className="pl-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(["all", "active", "draft", "paused", "revoked"] as const).map(
              (st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] capitalize transition-colors ${
                    statusFilter === st
                      ? "border-primary/40 bg-primary-muted text-primary-hover"
                      : "border-border bg-surface-elevated text-muted-foreground hover:text-foreground"
                  }`}
                >
                  {st}
                </button>
              )
            )}
            {allCapabilities.length > 0 && (
              <select
                value={capabilityFilter}
                onChange={(e) => setCapabilityFilter(e.target.value)}
                aria-label="Filter by capability"
                className="h-8 rounded-lg border border-border bg-surface-elevated px-2.5 font-mono text-[11px] text-foreground focus-visible:outline-2 focus-visible:outline-primary"
              >
                <option value="all">All capabilities</option>
                {allCapabilities.map((cap) => (
                  <option key={cap} value={cap}>
                    {cap}
                  </option>
                ))}
              </select>
            )}
          </div>
        </CardContent>
      </Card>

      {/* Grid + Detail Drawer */}
      <div className={`grid gap-4 ${selectedId ? "xl:grid-cols-3" : "grid-cols-1"}`}>
        <div className={selectedId ? "xl:col-span-2" : ""}>
          {filtered.length === 0 ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-16 text-center">
                <Bot className="h-6 w-6 text-subtle-foreground" strokeWidth={1.5} aria-hidden="true" />
                <p className="mt-3 text-sm font-medium text-foreground">
                  No matching agents found
                </p>
                <p className="mt-1 text-xs text-muted-foreground">
                  {agents.length === 0
                    ? "Register agents in Supabase or via the API to populate the directory"
                    : "Try clearing your search or status/capability filters"}
                </p>
              </CardContent>
            </Card>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {filtered.map((agent) => {
                const isSelected = selectedId === agent.id;
                return (
                  <Card
                    key={agent.id}
                    className={`flex flex-col transition-colors hover:border-border-strong ${
                      isSelected ? "border-primary/50 bg-surface-elevated/50" : "bg-surface"
                    }`}
                  >
                    <CardHeader className="pb-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <CardTitle className="truncate text-sm">
                            {agent.display_name}
                          </CardTitle>
                          <p className="mt-0.5 truncate font-mono text-[11px] text-subtle-foreground">
                            {agent.slug}
                          </p>
                        </div>
                        <Badge variant={statusVariant(agent.status)}>
                          {agent.status}
                        </Badge>
                      </div>
                    </CardHeader>
                    <CardContent className="flex flex-1 flex-col justify-between gap-4 pt-3">
                      <p className="line-clamp-2 text-xs leading-relaxed text-muted-foreground">
                        {agent.summary || "No description provided."}
                      </p>

                      <div className="flex flex-wrap gap-1.5">
                        {agent.capabilities.length === 0 ? (
                          <span className="font-mono text-[11px] text-subtle-foreground">
                            No capabilities
                          </span>
                        ) : (
                          agent.capabilities.map((c) => (
                            <Badge key={c.capability_key} variant="neutral">
                              {c.capability_key}
                            </Badge>
                          ))
                        )}
                      </div>

                      <div className="flex items-center justify-between border-t border-border pt-3">
                        <div className="flex items-center gap-3">
                          <div>
                            <p className="text-[11px] text-subtle-foreground">
                              Trust
                            </p>
                            <p className="font-mono text-base font-medium text-foreground tabular-nums">
                              {agent.effective_score.toFixed(1)}
                            </p>
                          </div>
                          <div>
                            <p className="text-[11px] text-subtle-foreground">
                              Sample
                            </p>
                            <div className="flex items-center gap-1.5">
                              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                                n={agent.sample_size}
                              </span>
                              <Badge variant={confidenceVariant(agent.confidence)}>
                                {agent.confidence}
                              </Badge>
                            </div>
                          </div>
                        </div>

                        <Button
                          size="sm"
                          variant={isSelected ? "default" : "secondary"}
                          onClick={() => openProfile(agent.id)}
                        >
                          Inspect
                        </Button>
                      </div>
                    </CardContent>
                  </Card>
                );
              })}
            </div>
          )}
        </div>

        {/* Live Profile Panel */}
        {selectedId && (
          <Card className="h-fit max-h-[calc(100vh-6rem)] overflow-y-auto overscroll-contain border-border-strong bg-surface xl:sticky xl:top-20">
            <CardHeader className="flex flex-row items-start justify-between gap-2">
              <div className="min-w-0">
                <CardTitle className="truncate text-sm">
                  {profile?.display_name ?? "Agent profile"}
                </CardTitle>
                <CardDescription className="truncate font-mono text-[11px]">
                  Live from GET /api/agents/:id/profile
                </CardDescription>
              </div>
              <button
                type="button"
                aria-label="Close profile panel"
                onClick={() => {
                  setSelectedId(null);
                  setProfile(null);
                }}
                className="rounded-lg p-1 text-subtle-foreground hover:bg-surface-elevated hover:text-foreground"
              >
                <X className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
              </button>
            </CardHeader>
            <CardContent className="space-y-4 pt-4 text-xs">
              {loadingProfile && (
                <div className="space-y-2 py-6">
                  <div className="h-4 w-2/3 animate-pulse rounded-md bg-surface-elevated" />
                  <div className="h-4 w-full animate-pulse rounded-md bg-surface-elevated" />
                  <div className="h-16 w-full animate-pulse rounded-lg bg-surface-elevated" />
                </div>
              )}

              {profileError && (
                <div className="rounded-lg border border-danger/30 bg-danger-muted p-3 text-danger">
                  {profileError}
                </div>
              )}

              {profile && (
                <>
                  <div className="grid grid-cols-3 gap-2 rounded-lg border border-border bg-background/60 p-3">
                    <div>
                      <p className="text-[11px] text-subtle-foreground">Score</p>
                      <p className="font-mono text-lg font-medium text-foreground tabular-nums">
                        {profile.reputation.score.toFixed(2)}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-subtle-foreground">Success</p>
                      <p className="font-mono text-lg font-medium text-success tabular-nums">
                        {profile.reputation.verified_successes}
                      </p>
                    </div>
                    <div>
                      <p className="text-[11px] text-subtle-foreground">Penalty</p>
                      <p className="font-mono text-lg font-medium text-danger tabular-nums">
                        {profile.reputation.verified_failures}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    <Badge variant={statusVariant(profile.status)}>{profile.status}</Badge>
                    <Badge variant="neutral">{profile.visibility}</Badge>
                    <Badge variant={confidenceVariant(profile.reputation.confidence)}>
                      confidence: {profile.reputation.confidence}
                    </Badge>
                  </div>

                  {profile.active_permissions && (
                    <div className="space-y-1.5">
                      <div className="flex items-center gap-1.5 text-[11px] font-medium text-subtle-foreground">
                        <KeyRound className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        <span>Active permissions (owner only)</span>
                      </div>
                      {profile.active_permissions.length === 0 ? (
                        <p className="text-muted-foreground">No explicit permissions granted</p>
                      ) : (
                        <ul className="space-y-1">
                          {profile.active_permissions.map((p, i) => (
                            <li
                              key={`${p.scope}-${i}`}
                              className="flex items-center justify-between rounded-lg border border-border bg-background/50 px-2.5 py-1.5 font-mono text-[11px]"
                            >
                              <span className="truncate">{p.scope}</span>
                              <Badge variant={p.effect === "allow" ? "success" : "danger"}>
                                {p.effect}
                              </Badge>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1.5 text-[11px] font-medium text-subtle-foreground">
                      <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                      <span>Verified reputation history</span>
                    </div>
                    {profile.reputation_history.length === 0 ? (
                      <p className="rounded-lg border border-dashed border-border p-3 text-muted-foreground">
                        No independently verified receipt outcomes yet. LLM auditor passes do not alter trust scores.
                      </p>
                    ) : (
                      <ul className="space-y-1.5">
                        {profile.reputation_history.slice(0, 8).map((ev) => (
                          <li
                            key={ev.id}
                            className="rounded-lg border border-border bg-background/50 p-2"
                          >
                            <div className="flex items-center justify-between font-mono text-[11px]">
                              <span className={ev.delta >= 0 ? "text-success" : "text-danger"}>
                                {ev.delta >= 0 ? "+" : ""}
                                {ev.delta.toFixed(2)} → {ev.score_after.toFixed(2)}
                              </span>
                              <span className="text-subtle-foreground">{ev.source_type}</span>
                            </div>
                            <p className="mt-1 text-[11px] text-muted-foreground">{ev.reason}</p>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>

                  <p className="border-t border-border pt-2 font-mono text-[10px] text-subtle-foreground">
                    Formula: {profile.reputation.formula}
                  </p>
                </>
              )}
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
