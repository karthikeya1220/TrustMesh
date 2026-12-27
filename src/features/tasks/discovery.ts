import type {
  AgentStatus,
  AgentVisibility,
  PermissionEffect,
  RiskLevel,
} from "@/types/database";
import { ORCHESTRATION_ROLES, type OrchestrationRole } from "./schemas";

export interface AgentCapabilityEntry {
  capability_key: string;
  risk_level: RiskLevel;
  archived_at: string | null;
}

export interface AgentPermissionEntry {
  scope: string;
  effect: PermissionEffect;
  resource_pattern: string;
  expires_at: string | null;
  revoked_at: string | null;
}

export interface DiscoveryCandidate {
  id: string;
  owner_id: string;
  status: AgentStatus;
  visibility: AgentVisibility;
  archived_at: string | null;
  trust_score: number;
  verified_successes?: number;
  verified_failures?: number;
  capabilities: AgentCapabilityEntry[];
  permissions: AgentPermissionEntry[];
}

export const ROLE_CAPABILITY_KEYS: Record<OrchestrationRole, readonly string[]> = {
  scout: ["feedback.analyze", "feedback.scout", "text.extract"],
  analyst: ["feedback.quantify", "feedback.analyze", "data.analyze"],
  auditor: ["feedback.audit", "verification.audit", "quality.review"],
};

const RISK_RANK: Record<RiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

function isPermissionActive(perm: AgentPermissionEntry, nowMs: number): boolean {
  if (perm.revoked_at !== null) return false;
  if (perm.expires_at !== null && Date.parse(perm.expires_at) <= nowMs) {
    return false;
  }
  return true;
}

function isDeniedForRole(
  agent: DiscoveryCandidate,
  role: OrchestrationRole,
  nowMs: number
): boolean {
  const deniedScopes = new Set(["*", "task.*", "task.execute", `role.${role}`]);
  return agent.permissions.some(
    (perm) =>
      isPermissionActive(perm, nowMs) &&
      perm.effect === "deny" &&
      deniedScopes.has(perm.scope)
  );
}

function scoreCandidateForRole(
  agent: DiscoveryCandidate,
  role: OrchestrationRole,
  requiredCapabilities: readonly string[],
  actorUserId: string,
  nowMs: number
): { eligible: true; roleMatches: number; requiredMatches: number; maxRisk: number } | { eligible: false; reason: string } {
  if (agent.archived_at !== null || agent.status !== "active") {
    return { eligible: false, reason: "AGENT_INACTIVE" };
  }
  if (agent.owner_id !== actorUserId && agent.visibility !== "public") {
    return { eligible: false, reason: "AGENT_NOT_AUTHORIZED" };
  }
  if (isDeniedForRole(agent, role, nowMs)) {
    return { eligible: false, reason: "PERMISSION_DENIED" };
  }

  const activeCaps = agent.capabilities.filter((c) => c.archived_at === null);
  const capKeys = new Set(activeCaps.map((c) => c.capability_key));

  const roleKeys = ROLE_CAPABILITY_KEYS[role];
  const roleMatches = roleKeys.filter((k) => capKeys.has(k)).length;
  if (roleMatches === 0) {
    return { eligible: false, reason: "MISSING_ROLE_CAPABILITY" };
  }

  const requiredMatches = requiredCapabilities.filter((k) => capKeys.has(k)).length;
  const maxRisk = activeCaps.reduce(
    (highest, cap) => Math.max(highest, RISK_RANK[cap.risk_level]),
    0
  );

  return { eligible: true, roleMatches, requiredMatches, maxRisk };
}

export type DiscoveryResult =
  | {
      ok: true;
      selected: Record<OrchestrationRole, DiscoveryCandidate>;
      decisions: Array<{
        role: OrchestrationRole;
        agent_id: string;
        role_matches: number;
        required_matches: number;
        trust_score: number;
        sample_size: number;
        confidence: "none" | "low" | "medium" | "high";
        reason: string;
      }>;
    }
  | {
      ok: false;
      missing_roles: OrchestrationRole[];
      missing_capabilities: string[];
      rejected_count: number;
    };

function effectiveReputation(agent: DiscoveryCandidate): {
  score: number;
  sampleSize: number;
  confidence: "none" | "low" | "medium" | "high";
} {
  const s = agent.verified_successes ?? 0;
  const f = agent.verified_failures ?? 0;
  const sampleSize = s + f;
  if (sampleSize > 0) {
    // Bayesian smoothing (prior=50, weight=5) prevents 1 success from outranking established agents
    const score = Math.round(((50 * 5 + s * 100) / (5 + sampleSize)) * 100) / 100;
    const confidence = sampleSize >= 10 ? "high" : sampleSize >= 3 ? "medium" : "low";
    return { score, sampleSize, confidence };
  }
  return {
    score: Number(agent.trust_score) || 50,
    sampleSize: 0,
    confidence: "none",
  };
}

/**
 * Deterministically selects three distinct eligible agents (Scout, Analyst,
 * Auditor) using real DB capabilities, permissions, status, and sample-size-aware
 * reputation. Never hardcodes agent IDs or fabricates scores.
 */
export function discoverAgentsForRoles(
  candidates: readonly DiscoveryCandidate[],
  requiredCapabilities: readonly string[],
  actorUserId: string,
  nowMs: number = Date.now()
): DiscoveryResult {
  const usedIds = new Set<string>();
  const selected = {} as Record<OrchestrationRole, DiscoveryCandidate>;
  const decisions: Array<{
    role: OrchestrationRole;
    agent_id: string;
    role_matches: number;
    required_matches: number;
    trust_score: number;
    sample_size: number;
    confidence: "none" | "low" | "medium" | "high";
    reason: string;
  }> = [];
  const missingRoles: OrchestrationRole[] = [];
  const missingCapabilities = new Set<string>();
  let rejectedCount = 0;

  for (const role of ORCHESTRATION_ROLES) {
    const scored = candidates
      .filter((c) => !usedIds.has(c.id))
      .map((agent) => ({
        agent,
        rep: effectiveReputation(agent),
        score: scoreCandidateForRole(
          agent,
          role,
          requiredCapabilities,
          actorUserId,
          nowMs
        ),
      }));

    const eligible = scored.filter(
      (
        entry
      ): entry is {
        agent: DiscoveryCandidate;
        rep: { score: number; sampleSize: number; confidence: "none" | "low" | "medium" | "high" };
        score: Extract<typeof entry.score, { eligible: true }>;
      } => entry.score.eligible
    );
    rejectedCount += scored.length - eligible.length;

    if (eligible.length === 0) {
      missingRoles.push(role);
      for (const cap of ROLE_CAPABILITY_KEYS[role]) {
        missingCapabilities.add(cap);
      }
      continue;
    }

    eligible.sort((a, b) => {
      if (b.score.roleMatches !== a.score.roleMatches) {
        return b.score.roleMatches - a.score.roleMatches;
      }
      if (b.score.requiredMatches !== a.score.requiredMatches) {
        return b.score.requiredMatches - a.score.requiredMatches;
      }
      if (b.rep.score !== a.rep.score) {
        return b.rep.score - a.rep.score;
      }
      if (a.score.maxRisk !== b.score.maxRisk) {
        return a.score.maxRisk - b.score.maxRisk;
      }
      return a.agent.id.localeCompare(b.agent.id);
    });

    const winner = eligible[0]!;
    usedIds.add(winner.agent.id);
    selected[role] = winner.agent;
    decisions.push({
      role,
      agent_id: winner.agent.id,
      role_matches: winner.score.roleMatches,
      required_matches: winner.score.requiredMatches,
      trust_score: winner.rep.score,
      sample_size: winner.rep.sampleSize,
      confidence: winner.rep.confidence,
      reason: `Eligible for ${role}: ${winner.score.roleMatches} role capability match(es), ${winner.score.requiredMatches} task capability match(es), smoothed trust=${winner.rep.score} (n=${winner.rep.sampleSize}, confidence=${winner.rep.confidence}).`,
    });
  }

  if (missingRoles.length > 0) {
    return {
      ok: false,
      missing_roles: missingRoles,
      missing_capabilities: [...missingCapabilities],
      rejected_count: rejectedCount,
    };
  }

  return { ok: true, selected, decisions };
}
