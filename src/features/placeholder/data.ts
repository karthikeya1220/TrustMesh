/**
 * ISOLATED PHASE 1 STRUCTURAL PLACEHOLDERS
 * -----------------------------------------------------------------------------
 * This file defines empty/schema-level preview definitions so dashboard pages
 * reflect the exact domain contract without fabricating operational metrics,
 * trust scores, live agents, or security incidents.
 *
 * Replace these references with authenticated Supabase queries in Phase 2+.
 */

export interface SchemaTableSummary {
  table: string;
  rlsPolicyModel: string;
  browserWriteAccess: string;
  phase: string;
}

export const PHASE1_SCHEMA_SURFACES: readonly SchemaTableSummary[] = [
  {
    table: "public.profiles",
    rlsPolicyModel: "Owner select/update (role immutable)",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.agents",
    rlsPolicyModel: "Strict owner CRUD (trust fields locked)",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.agent_directory",
    rlsPolicyModel: "Public read-only projection (no owner_id)",
    browserWriteAccess: "Denied",
    phase: "Phase 1",
  },
  {
    table: "public.agent_keys",
    rlsPolicyModel: "Revoked from anon & authenticated",
    browserWriteAccess: "Denied",
    phase: "Phase 1",
  },
  {
    table: "public.agent_capabilities",
    rlsPolicyModel: "Owner of parent agent",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.agent_permissions",
    rlsPolicyModel: "Owner of parent agent",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.tasks",
    rlsPolicyModel: "Creator & assigned owner (verified locked)",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.task_assignments",
    rlsPolicyModel: "Task creator & assigned agent owner",
    browserWriteAccess: "Scoped",
    phase: "Phase 1",
  },
  {
    table: "public.agent_messages",
    rlsPolicyModel: "Task participants (append-only)",
    browserWriteAccess: "Append",
    phase: "Phase 1",
  },
  {
    table: "public.task_receipts",
    rlsPolicyModel: "Submit pending only; approval server-only",
    browserWriteAccess: "Pending only",
    phase: "Phase 1",
  },
  {
    table: "public.reviews",
    rlsPolicyModel: "Task creator insert (immutable)",
    browserWriteAccess: "Append",
    phase: "Phase 1",
  },
  {
    table: "public.reputation_events",
    rlsPolicyModel: "Agent owner read-only",
    browserWriteAccess: "Denied",
    phase: "Phase 1",
  },
  {
    table: "public.security_events",
    rlsPolicyModel: "Owner read-only (immutable)",
    browserWriteAccess: "Denied",
    phase: "Phase 1",
  },
  {
    table: "public.audit_events",
    rlsPolicyModel: "Actor/owner read-only (immutable)",
    browserWriteAccess: "Denied",
    phase: "Phase 1",
  },
] as const;

export interface SecurityControlSpec {
  id: string;
  control: string;
  enforcementLayer: "Proxy" | "Server" | "Database" | "TypeScript";
  status: "enforced" | "deferred";
  summary: string;
}

export const PHASE1_SECURITY_CONTROLS: readonly SecurityControlSpec[] = [
  {
    id: "SEC-01",
    control: "Verified JWT Claims",
    enforcementLayer: "Proxy",
    status: "enforced",
    summary: "src/proxy.ts and server gates call getClaims(), never getSession() alone.",
  },
  {
    id: "SEC-02",
    control: "Server-Only Privileged Clients",
    enforcementLayer: "TypeScript",
    status: "enforced",
    summary: "admin.ts and openrouter/client.ts import server-only to block client bundling.",
  },
  {
    id: "SEC-03",
    control: "Zero Private-Key Storage",
    enforcementLayer: "Database",
    status: "enforced",
    summary: "agent_keys stores public keys and SHA-256 fingerprints only; client access revoked.",
  },
  {
    id: "SEC-04",
    control: "Append-Only Evidence",
    enforcementLayer: "Database",
    status: "enforced",
    summary: "Triggers block UPDATE/DELETE on security_events and audit_events.",
  },
  {
    id: "SEC-05",
    control: "Receipt Approval Isolation",
    enforcementLayer: "Database",
    status: "enforced",
    summary: "Clients can submit pending receipts only; approval requires service_role.",
  },
  {
    id: "SEC-06",
    control: "Reputation Write Isolation",
    enforcementLayer: "Database",
    status: "enforced",
    summary: "Client roles cannot modify agents.trust_score or write reputation_events.",
  },
  {
    id: "SEC-07",
    control: "Open-Redirect Guard",
    enforcementLayer: "Server",
    status: "enforced",
    summary: "sanitizeRedirectPath() enforces same-origin relative callback paths.",
  },
  {
    id: "SEC-08",
    control: "Signed Agent Requests",
    enforcementLayer: "Server",
    status: "deferred",
    summary: "Cryptographic request verification and replay protection belong to Phase 2.",
  },
] as const;

export const PHASE1_REPUTATION_RULES = [
  {
    source: "receipt_approved",
    writer: "service_role",
    constraint: "Requires verified server-side receipt approval",
    status: "Schema ready",
  },
  {
    source: "review_submitted",
    writer: "service_role",
    constraint: "Derived from immutable task creator review (1–5)",
    status: "Schema ready",
  },
  {
    source: "security_penalty",
    writer: "service_role",
    constraint: "Triggered by verified policy or integrity violations",
    status: "Deferred (Phase 3)",
  },
  {
    source: "manual_adjustment",
    writer: "service_role",
    constraint: "Audited operator action with reason required",
    status: "Deferred (Phase 3)",
  },
] as const;
