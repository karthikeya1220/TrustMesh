import "server-only";

import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type { AgentStatus, AgentVisibility, PermissionEffect, ReputationSource, RiskLevel } from "@/types/database";

export const REPUTATION_PRIOR_SCORE = 50;
export const REPUTATION_PRIOR_WEIGHT = 5;

export type ReputationConfidence = "none" | "low" | "medium" | "high";

export interface ReputationMetrics {
  score: number;
  verified_successes: number;
  verified_failures: number;
  sample_size: number;
  confidence: ReputationConfidence;
  formula: string;
}

/**
 * Deterministic Bayesian-smoothed reputation score on [0, 100].
 * Prior = 50 with weight = 5 prevents small samples (e.g. 1 success) from
 * appearing definitively trustworthy or outranking established agents.
 */
export function computeReputationMetrics(
  verifiedSuccesses: number,
  verifiedFailures: number
): ReputationMetrics {
  const s = Math.max(0, Math.floor(verifiedSuccesses));
  const f = Math.max(0, Math.floor(verifiedFailures));
  const sampleSize = s + f;
  const raw =
    (REPUTATION_PRIOR_SCORE * REPUTATION_PRIOR_WEIGHT + s * 100) /
    (REPUTATION_PRIOR_WEIGHT + sampleSize);
  const score = Math.round(raw * 100) / 100;

  let confidence: ReputationConfidence = "none";
  if (sampleSize >= 10) confidence = "high";
  else if (sampleSize >= 3) confidence = "medium";
  else if (sampleSize >= 1) confidence = "low";

  return {
    score,
    verified_successes: s,
    verified_failures: f,
    sample_size: sampleSize,
    confidence,
    formula: "round((50 * 5 + verified_successes * 100) / (5 + sample_size), 2)",
  };
}

export interface AgentProfileResponse {
  id: string;
  slug: string;
  display_name: string;
  summary: string;
  category: string;
  status: AgentStatus;
  visibility: AgentVisibility;
  owner_id?: string;
  capabilities: Array<{
    capability_key: string;
    risk_level: RiskLevel;
  }>;
  active_permissions?: Array<{
    scope: string;
    effect: PermissionEffect;
    resource_pattern: string;
    expires_at: string | null;
  }>;
  reputation: ReputationMetrics & { stored_trust_score: number };
  reputation_history: Array<{
    id: string;
    source_type: ReputationSource;
    source_id: string | null;
    delta: number;
    score_after: number;
    reason: string;
    created_at: string;
  }>;
  completed_task_evidence: Array<{
    task_id: string;
    role: string | null;
    status: string;
    updated_at: string;
  }>;
}

export interface TrustRepository {
  awardVerifiedReputation(input: {
    actorProfileId: string;
    agentId: string;
    receiptId: string;
    outcome: "success" | "failure";
    reason: string;
    requestId: string;
  }): Promise<
    | { ok: true; event_id: string; new_score: number; successes: number; failures: number }
    | { ok: false; code: string }
  >;
  getAgentProfileData(agentId: string): Promise<{
    agent: {
      id: string;
      owner_id: string;
      slug: string;
      display_name: string;
      summary: string;
      category: string;
      status: AgentStatus;
      visibility: AgentVisibility;
      trust_score: number;
      archived_at: string | null;
    } | null;
    capabilities: Array<{ capability_key: string; risk_level: RiskLevel; archived_at: string | null }>;
    permissions: Array<{
      scope: string;
      effect: PermissionEffect;
      resource_pattern: string;
      expires_at: string | null;
      revoked_at: string | null;
    }>;
    reputation_events: Array<{
      id: string;
      source_type: ReputationSource;
      source_id: string | null;
      delta: number;
      score_after: number;
      reason: string;
      created_at: string;
    }>;
    completed_assignments: Array<{
      task_id: string;
      task_created_by: string;
      task_visibility: string;
      role: string | null;
      status: string;
      updated_at: string;
    }>;
  }>;
  getTaskOwner(taskId: string): Promise<{ id: string; created_by: string } | null>;
  getTaskAuditTrail(taskId: string): Promise<Array<{
    id: string;
    action: string;
    outcome: string;
    actor_profile_id: string | null;
    actor_agent_id: string | null;
    resource_type: string;
    resource_id: string | null;
    request_id: string | null;
    metadata: Record<string, unknown>;
    created_at: string;
  }>>;
}

export async function awardVerifiedReputation(
  params: {
    actorUserId: string;
    agentId: string;
    receiptId: string;
    outcome: "success" | "failure";
    reason: string;
    requestId: string;
  },
  repo: TrustRepository
) {
  return repo.awardVerifiedReputation({
    actorProfileId: params.actorUserId,
    agentId: params.agentId,
    receiptId: params.receiptId,
    outcome: params.outcome,
    reason: params.reason,
    requestId: params.requestId,
  });
}

export async function getAuthorizedAgentProfile(
  params: { actorUserId: string; agentId: string },
  repo: TrustRepository
): Promise<
  | { ok: true; data: AgentProfileResponse }
  | { ok: false; status: 403 | 404; code: string; message: string }
> {
  const bundle = await repo.getAgentProfileData(params.agentId);
  if (!bundle.agent) {
    return { ok: false, status: 404, code: "AGENT_NOT_FOUND", message: "Agent not found" };
  }

  const isOwner = bundle.agent.owner_id === params.actorUserId;
  if (!isOwner && bundle.agent.visibility !== "public") {
    return {
      ok: false,
      status: 403,
      code: "FORBIDDEN",
      message: "Not authorized to inspect this agent profile",
    };
  }

  const successes = bundle.reputation_events.filter(
    (e) => e.source_type === "receipt_approved"
  ).length;
  const failures = bundle.reputation_events.filter(
    (e) => e.source_type === "security_penalty"
  ).length;
  const metrics = computeReputationMetrics(successes, failures);

  const nowMs = Date.now();
  const activePermissions = bundle.permissions.filter(
    (p) =>
      p.revoked_at === null &&
      (p.expires_at === null || Date.parse(p.expires_at) > nowMs)
  );

  const visibleCompleted = bundle.completed_assignments
    .filter(
      (a) =>
        a.task_created_by === params.actorUserId || a.task_visibility === "public"
    )
    .map((a) => ({
      task_id: a.task_id,
      role: a.role,
      status: a.status,
      updated_at: a.updated_at,
    }));

  return {
    ok: true,
    data: {
      id: bundle.agent.id,
      slug: bundle.agent.slug,
      display_name: bundle.agent.display_name,
      summary: bundle.agent.summary,
      category: bundle.agent.category,
      status: bundle.agent.status,
      visibility: bundle.agent.visibility,
      ...(isOwner ? { owner_id: bundle.agent.owner_id } : {}),
      capabilities: bundle.capabilities
        .filter((c) => c.archived_at === null)
        .map((c) => ({
          capability_key: c.capability_key,
          risk_level: c.risk_level,
        })),
      ...(isOwner
        ? {
            active_permissions: activePermissions.map((p) => ({
              scope: p.scope,
              effect: p.effect,
              resource_pattern: p.resource_pattern,
              expires_at: p.expires_at,
            })),
          }
        : {}),
      reputation: {
        ...metrics,
        stored_trust_score: Number(bundle.agent.trust_score),
      },
      reputation_history: bundle.reputation_events,
      completed_task_evidence: visibleCompleted,
    },
  };
}

export async function getAuthorizedTaskAuditTrail(
  params: { actorUserId: string; taskId: string },
  repo: TrustRepository
): Promise<
  | {
      ok: true;
      data: {
        task_id: string;
        events: Awaited<ReturnType<TrustRepository["getTaskAuditTrail"]>>;
      };
    }
  | { ok: false; status: 403 | 404; code: string; message: string }
> {
  const task = await repo.getTaskOwner(params.taskId);
  if (!task) {
    return { ok: false, status: 404, code: "TASK_NOT_FOUND", message: "Task not found" };
  }
  if (task.created_by !== params.actorUserId) {
    return {
      ok: false,
      status: 403,
      code: "FORBIDDEN",
      message: "Not authorized to view audit events for this task",
    };
  }

  const events = await repo.getTaskAuditTrail(task.id);
  return { ok: true, data: { task_id: task.id, events } };
}

export function createSupabaseTrustRepository(
  admin: ReturnType<typeof createSupabaseAdminClient> = createSupabaseAdminClient()
): TrustRepository {
  return {
    async awardVerifiedReputation(input) {
      const { data, error } = await admin.rpc("award_verified_reputation", {
        p_actor_profile_id: input.actorProfileId,
        p_agent_id: input.agentId,
        p_receipt_id: input.receiptId,
        p_outcome: input.outcome,
        p_reason: input.reason,
        p_request_id: input.requestId,
      });

      if (error) {
        const msg = error.message ?? "";
        if (error.code === "23505") {
          return { ok: false, code: "REPUTATION_ALREADY_AWARDED" };
        }
        for (const known of [
          "SELF_VERIFICATION_FORBIDDEN",
          "REVIEWER_NOT_TASK_OWNER",
          "AGENT_NOT_ASSIGNED_TO_TASK",
          "RECEIPT_ALREADY_SCORED",
          "RECEIPT_NOT_APPROVED",
          "RECEIPT_NOT_FAILED",
          "RECEIPT_AGENT_MISMATCH",
          "RECEIPT_NOT_FOUND",
          "AGENT_NOT_FOUND",
        ]) {
          if (msg.includes(known)) return { ok: false, code: known };
        }
        return { ok: false, code: "REPUTATION_AWARD_FAILED" };
      }

      const row = Array.isArray(data) ? data[0] : null;
      if (!row) return { ok: false, code: "REPUTATION_AWARD_FAILED" };
      return {
        ok: true,
        event_id: row.reputation_event_id,
        new_score: Number(row.new_trust_score),
        successes: row.verified_successes,
        failures: row.verified_failures,
      };
    },

    async getAgentProfileData(agentId) {
      const { data: agent } = await admin
        .from("agents")
        .select("id, owner_id, slug, display_name, summary, category, status, visibility, trust_score, archived_at")
        .eq("id", agentId)
        .maybeSingle();

      if (!agent) {
        return {
          agent: null,
          capabilities: [],
          permissions: [],
          reputation_events: [],
          completed_assignments: [],
        };
      }

      const [capsRes, permsRes, repRes, assignRes] = await Promise.all([
        admin
          .from("agent_capabilities")
          .select("capability_key, risk_level, archived_at")
          .eq("agent_id", agentId),
        admin
          .from("agent_permissions")
          .select("scope, effect, resource_pattern, expires_at, revoked_at")
          .eq("agent_id", agentId),
        admin
          .from("reputation_events")
          .select("id, source_type, source_id, delta, score_after, reason, created_at")
          .eq("agent_id", agentId)
          .order("created_at", { ascending: false })
          .limit(50),
        admin
          .from("task_assignments")
          .select("task_id, role, status, updated_at")
          .eq("agent_id", agentId)
          .eq("status", "completed")
          .order("updated_at", { ascending: false })
          .limit(25),
      ]);

      const assignmentRows = (assignRes.data ?? []) as Array<{
        task_id: string;
        role: string | null;
        status: string;
        updated_at: string;
      }>;
      const taskIds = assignmentRows.map((a) => a.task_id);
      const taskMap = new Map<string, { created_by: string; visibility: string }>();
      if (taskIds.length > 0) {
        const { data: tasks } = await admin
          .from("tasks")
          .select("id, created_by, visibility")
          .in("id", taskIds);
        for (const t of tasks ?? []) {
          taskMap.set(t.id, { created_by: t.created_by, visibility: t.visibility });
        }
      }

      return {
        agent,
        capabilities: capsRes.data ?? [],
        permissions: permsRes.data ?? [],
        reputation_events: (repRes.data ?? []).map((e) => ({
          ...e,
          delta: Number(e.delta),
          score_after: Number(e.score_after),
        })),
        completed_assignments: assignmentRows.map((a) => {
          const meta = taskMap.get(a.task_id);
          return {
            ...a,
            task_created_by: meta?.created_by ?? "",
            task_visibility: meta?.visibility ?? "private",
          };
        }),
      };
    },

    async getTaskOwner(taskId) {
      const { data } = await admin
        .from("tasks")
        .select("id, created_by")
        .eq("id", taskId)
        .maybeSingle();
      return data ?? null;
    },

    async getTaskAuditTrail(taskId) {
      const { data } = await admin
        .from("audit_events")
        .select("id, action, outcome, actor_profile_id, actor_agent_id, resource_type, resource_id, request_id, metadata, created_at")
        .or(`resource_id.eq.${taskId},metadata->>task_id.eq.${taskId}`)
        .order("created_at", { ascending: true })
        .limit(200);

      return (data ?? []).map((row) => ({
        ...row,
        metadata: (row.metadata && typeof row.metadata === "object"
          ? row.metadata
          : {}) as Record<string, unknown>,
      }));
    },
  };
}
