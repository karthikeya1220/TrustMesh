import "server-only";

import {
  isOpenRouterConfigured,
  isServiceRoleConfigured,
  isSupabaseConfigured,
} from "@/config/env";
import { computeReputationMetrics } from "@/features/trust/reputation";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type {
  AgentStatus,
  AgentVisibility,
  AuditOutcome,
  MessageType,
  MessageVerificationStatus,
  ReputationSource,
  RiskLevel,
  SecuritySeverity,
  TaskPriority,
  TaskStatus,
} from "@/types/database";

export interface DashboardAgentItem {
  id: string;
  owner_id: string;
  is_owner: boolean;
  slug: string;
  display_name: string;
  summary: string;
  category: string;
  status: AgentStatus;
  visibility: AgentVisibility;
  archived_at: string | null;
  stored_trust_score: number;
  verified_successes: number;
  verified_failures: number;
  sample_size: number;
  confidence: "none" | "low" | "medium" | "high";
  effective_score: number;
  capabilities: Array<{ capability_key: string; risk_level: RiskLevel }>;
  active_key_id: string | null;
  active_key_version: number | null;
}

export interface DashboardTaskItem {
  id: string;
  created_by: string;
  title: string;
  description: string;
  status: TaskStatus;
  priority: TaskPriority;
  required_capabilities: string[];
  result: Record<string, unknown> | null;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
  assignments: Array<{
    agent_id: string;
    role: string | null;
    status: string;
    agent_name: string;
  }>;
  messages: Array<{
    id: string;
    sender_agent_id: string | null;
    message_type: MessageType;
    content: string;
    verification_status: MessageVerificationStatus;
    created_at: string;
  }>;
}

export interface DashboardSecurityEvent {
  id: string;
  agent_id: string | null;
  event_type: string;
  severity: SecuritySeverity;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface DashboardAuditEvent {
  id: string;
  actor_profile_id: string | null;
  actor_agent_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: AuditOutcome;
  request_id: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface DashboardReputationEvent {
  id: string;
  agent_id: string;
  agent_name: string;
  source_type: ReputationSource;
  source_id: string | null;
  delta: number;
  score_after: number;
  reason: string;
  created_at: string;
}

function getSafeAdmin() {
  if (!isSupabaseConfigured() || !isServiceRoleConfigured()) return null;
  return createSupabaseAdminClient();
}

export async function loadAgentsForUser(
  userId: string
): Promise<DashboardAgentItem[]> {
  const admin = getSafeAdmin();
  if (!admin) return [];

  const { data: agents } = await admin
    .from("agents")
    .select(
      "id, owner_id, slug, display_name, summary, category, status, visibility, archived_at, trust_score"
    )
    .or(`owner_id.eq.${userId},visibility.eq.public`)
    .order("created_at", { ascending: false })
    .limit(100);

  if (!agents || agents.length === 0) return [];
  const ids = agents.map((a) => a.id);

  const [capsRes, repRes, keysRes] = await Promise.all([
    admin
      .from("agent_capabilities")
      .select("agent_id, capability_key, risk_level, archived_at")
      .in("agent_id", ids),
    admin
      .from("reputation_events")
      .select("agent_id, source_type")
      .in("agent_id", ids),
    admin
      .from("agent_keys")
      .select("agent_id, key_id, key_version, status")
      .in("agent_id", ids)
      .eq("status", "active"),
  ]);

  const capsByAgent = new Map<string, Array<{ capability_key: string; risk_level: RiskLevel }>>();
  for (const c of capsRes.data ?? []) {
    if (c.archived_at !== null) continue;
    const list = capsByAgent.get(c.agent_id) ?? [];
    list.push({ capability_key: c.capability_key, risk_level: c.risk_level });
    capsByAgent.set(c.agent_id, list);
  }

  const repCounts = new Map<string, { s: number; f: number }>();
  for (const r of repRes.data ?? []) {
    const cur = repCounts.get(r.agent_id) ?? { s: 0, f: 0 };
    if (r.source_type === "receipt_approved") cur.s += 1;
    if (r.source_type === "security_penalty") cur.f += 1;
    repCounts.set(r.agent_id, cur);
  }

  const activeKeyByAgent = new Map<string, { key_id: string; key_version: number }>();
  for (const k of keysRes.data ?? []) {
    if (!activeKeyByAgent.has(k.agent_id)) {
      activeKeyByAgent.set(k.agent_id, { key_id: k.key_id, key_version: k.key_version });
    }
  }

  return agents.map((a) => {
    const counts = repCounts.get(a.id) ?? { s: 0, f: 0 };
    const metrics = computeReputationMetrics(counts.s, counts.f);
    const activeKey = activeKeyByAgent.get(a.id);
    const isOwner = a.owner_id === userId;
    return {
      id: a.id,
      owner_id: isOwner ? a.owner_id : "",
      is_owner: isOwner,
      slug: a.slug,
      display_name: a.display_name,
      summary: a.summary,
      category: a.category,
      status: a.status,
      visibility: a.visibility,
      archived_at: a.archived_at,
      stored_trust_score: Number(a.trust_score),
      verified_successes: metrics.verified_successes,
      verified_failures: metrics.verified_failures,
      sample_size: metrics.sample_size,
      confidence: metrics.confidence,
      effective_score: metrics.score,
      capabilities: capsByAgent.get(a.id) ?? [],
      active_key_id: isOwner ? (activeKey?.key_id ?? null) : null,
      active_key_version: isOwner ? (activeKey?.key_version ?? null) : null,
    };
  });
}

export async function loadTasksForUser(
  userId: string
): Promise<DashboardTaskItem[]> {
  const admin = getSafeAdmin();
  if (!admin) return [];

  const { data: tasks } = await (admin as unknown as {
    from: (t: "tasks") => {
      select: (c: string) => {
        eq: (k: string, v: string) => {
          order: (k: string, o: { ascending: boolean }) => {
            limit: (n: number) => Promise<{
              data: Array<{
                id: string;
                created_by: string;
                title: string;
                description: string;
                status: TaskStatus;
                priority: TaskPriority;
                required_capabilities: string[];
                result: Record<string, unknown> | null;
                archived_at: string | null;
                created_at: string;
                updated_at: string;
              }> | null;
            }>;
          };
        };
      };
    };
  })
    .from("tasks")
    .select(
      "id, created_by, title, description, status, priority, required_capabilities, result, archived_at, created_at, updated_at"
    )
    .eq("created_by", userId)
    .order("created_at", { ascending: false })
    .limit(50);

  if (!tasks || tasks.length === 0) return [];
  const taskIds = tasks.map((t) => t.id);

  const [assignRes, msgRes] = await Promise.all([
    admin
      .from("task_assignments")
      .select("task_id, agent_id, role, status")
      .in("task_id", taskIds),
    admin
      .from("agent_messages")
      .select("id, task_id, sender_agent_id, message_type, content, verification_status, created_at")
      .in("task_id", taskIds)
      .order("created_at", { ascending: true }),
  ]);

  const assignAgentIds = [...new Set((assignRes.data ?? []).map((a) => a.agent_id))];
  const agentNames = new Map<string, string>();
  if (assignAgentIds.length > 0) {
    const { data: names } = await admin
      .from("agents")
      .select("id, display_name")
      .in("id", assignAgentIds);
    for (const n of names ?? []) agentNames.set(n.id, n.display_name);
  }

  const assignsByTask = new Map<string, DashboardTaskItem["assignments"]>();
  for (const a of assignRes.data ?? []) {
    const list = assignsByTask.get(a.task_id) ?? [];
    list.push({
      agent_id: a.agent_id,
      role: a.role,
      status: a.status,
      agent_name: agentNames.get(a.agent_id) ?? a.agent_id.slice(0, 8),
    });
    assignsByTask.set(a.task_id, list);
  }

  const msgsByTask = new Map<string, DashboardTaskItem["messages"]>();
  for (const m of msgRes.data ?? []) {
    const list = msgsByTask.get(m.task_id) ?? [];
    list.push({
      id: m.id,
      sender_agent_id: m.sender_agent_id,
      message_type: m.message_type,
      content: m.content,
      verification_status: m.verification_status,
      created_at: m.created_at,
    });
    msgsByTask.set(m.task_id, list);
  }

  return tasks.map((t) => ({
    ...t,
    assignments: assignsByTask.get(t.id) ?? [],
    messages: msgsByTask.get(t.id) ?? [],
  }));
}

export async function loadSecurityEventsForUser(
  userId: string
): Promise<DashboardSecurityEvent[]> {
  const admin = getSafeAdmin();
  if (!admin) return [];

  const { data } = await admin
    .from("security_events")
    .select("id, agent_id, event_type, severity, summary, details, created_at")
    .eq("profile_id", userId)
    .order("created_at", { ascending: false })
    .limit(50);

  return (data ?? []).map((e) => ({
    ...e,
    details: (e.details && typeof e.details === "object"
      ? e.details
      : {}) as Record<string, unknown>,
  }));
}

export async function loadAuditEventsForUser(
  userId: string
): Promise<DashboardAuditEvent[]> {
  const admin = getSafeAdmin();
  if (!admin) return [];

  const { data } = await admin
    .from("audit_events")
    .select(
      "id, actor_profile_id, actor_agent_id, action, resource_type, resource_id, outcome, request_id, metadata, created_at"
    )
    .eq("actor_profile_id", userId)
    .order("created_at", { ascending: false })
    .limit(120);

  return (data ?? []).map((e) => ({
    ...e,
    metadata: (e.metadata && typeof e.metadata === "object"
      ? e.metadata
      : {}) as Record<string, unknown>,
  }));
}

export async function loadOverviewSnapshot(userId: string) {
  const [agents, tasks, securityEvents, auditEvents] = await Promise.all([
    loadAgentsForUser(userId),
    loadTasksForUser(userId),
    loadSecurityEventsForUser(userId),
    loadAuditEventsForUser(userId),
  ]);

  const activeAgents = agents.filter(
    (a) => a.status === "active" && a.archived_at === null
  );
  const verifiedOutcomes = agents.reduce(
    (sum, a) => sum + a.verified_successes,
    0
  );
  const averageTrust =
    agents.length > 0
      ? Math.round(
          (agents.reduce((sum, a) => sum + a.effective_score, 0) /
            agents.length) *
            10
        ) / 10
      : 0;

  const distribution = [
    { label: "0–24", count: agents.filter((a) => a.effective_score < 25).length },
    {
      label: "25–49",
      count: agents.filter(
        (a) => a.effective_score >= 25 && a.effective_score < 50
      ).length,
    },
    {
      label: "50–74",
      count: agents.filter(
        (a) => a.effective_score >= 50 && a.effective_score < 75
      ).length,
    },
    {
      label: "75–100",
      count: agents.filter((a) => a.effective_score >= 75).length,
    },
  ];

  const statusBreakdown = (["active", "draft", "paused", "revoked"] as const).map(
    (status) => ({
      status,
      count: agents.filter((a) => a.status === status).length,
    })
  );

  return {
    env: {
      supabase: isSupabaseConfigured(),
      openrouter: isOpenRouterConfigured(),
      serviceRole: isServiceRoleConfigured(),
    },
    kpis: {
      registeredAgents: agents.length,
      activeAgents: activeAgents.length,
      verifiedOutcomes,
      averageTrust,
    },
    distribution,
    statusBreakdown,
    recentTasks: tasks.slice(0, 6),
    recentSecurityEvents: securityEvents.slice(0, 6),
    recentActivity: auditEvents.slice(0, 8),
  };
}

export async function loadReputationEventsForUser(
  userId: string
): Promise<{
  agents: DashboardAgentItem[];
  events: DashboardReputationEvent[];
}> {
  const agents = await loadAgentsForUser(userId);
  const admin = getSafeAdmin();
  if (!admin || agents.length === 0) {
    return { agents, events: [] };
  }

  const nameMap = new Map(agents.map((a) => [a.id, a.display_name]));
  const { data } = await admin
    .from("reputation_events")
    .select(
      "id, agent_id, source_type, source_id, delta, score_after, reason, created_at"
    )
    .in(
      "agent_id",
      agents.map((a) => a.id)
    )
    .order("created_at", { ascending: false })
    .limit(60);

  return {
    agents: [...agents].sort((a, b) => b.effective_score - a.effective_score),
    events: (data ?? []).map((e) => ({
      ...e,
      agent_name: nameMap.get(e.agent_id) ?? e.agent_id.slice(0, 8),
      delta: Number(e.delta),
      score_after: Number(e.score_after),
    })),
  };
}
