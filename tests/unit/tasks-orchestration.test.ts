import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it } from "vitest";
import { POST as createTaskRoute } from "@/app/api/tasks/route";
import { POST as runTaskRoute } from "@/app/api/tasks/[taskId]/run/route";
import { POST as cancelTaskRoute } from "@/app/api/tasks/[taskId]/cancel/route";
import type { AuditEventPayload } from "@/features/keys/service";
import {
  discoverAgentsForRoles,
  type DiscoveryCandidate,
} from "@/features/tasks/discovery";
import {
  cancelTask,
  createTask,
  runTaskOrchestration,
  type LlmCompletionFn,
  type TaskRecord,
  type TaskServiceRepository,
} from "@/features/tasks/orchestrator";
import type { TaskStatus } from "@/types/database";

const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_USER_ID = "22222222-2222-4222-8222-222222222222";
const FIXED_NOW_MS = Date.parse("2026-12-27T17:00:00Z");

const SCOUT_AGENT: DiscoveryCandidate = {
  id: "a1000000-0000-4000-8000-000000000001",
  owner_id: OWNER_ID,
  status: "active",
  visibility: "private",
  archived_at: null,
  trust_score: 80,
  capabilities: [
    { capability_key: "feedback.scout", risk_level: "low", archived_at: null },
    { capability_key: "feedback.analyze", risk_level: "low", archived_at: null },
  ],
  permissions: [],
};

const ANALYST_AGENT: DiscoveryCandidate = {
  id: "a1000000-0000-4000-8000-000000000002",
  owner_id: OTHER_USER_ID,
  status: "active",
  visibility: "public",
  archived_at: null,
  trust_score: 75,
  capabilities: [
    { capability_key: "feedback.quantify", risk_level: "low", archived_at: null },
    { capability_key: "data.analyze", risk_level: "medium", archived_at: null },
  ],
  permissions: [],
};

const AUDITOR_AGENT: DiscoveryCandidate = {
  id: "a1000000-0000-4000-8000-000000000003",
  owner_id: OWNER_ID,
  status: "active",
  visibility: "private",
  archived_at: null,
  trust_score: 90,
  capabilities: [
    { capability_key: "feedback.audit", risk_level: "low", archived_at: null },
    { capability_key: "verification.audit", risk_level: "low", archived_at: null },
  ],
  permissions: [],
};

function createInMemoryTaskRepo(candidates: DiscoveryCandidate[]) {
  const tasks = new Map<string, TaskRecord>();
  const assignments: Array<{ task_id: string; agent_id: string; role: string; status: string }> = [];
  const messages: Array<{ task_id: string; sender_agent_id: string; message_type: string; content: string }> = [];
  const results = new Map<string, Record<string, unknown> | null>();
  const audits: AuditEventPayload[] = [];
  let seq = 0;

  const repo: TaskServiceRepository = {
    async createTask(input) {
      seq += 1;
      const id = `c1000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
      const record: TaskRecord = {
        id,
        created_by: input.createdBy,
        title: input.title,
        description: input.description,
        status: "open",
        visibility: input.visibility,
        priority: input.priority,
        required_capabilities: input.requiredCapabilities,
        constraints: input.constraints,
        archived_at: null,
      };
      tasks.set(id, record);
      return record;
    },
    async getTask(taskId) {
      return tasks.get(taskId) ?? null;
    },
    async listDiscoveryCandidates() {
      return candidates;
    },
    async assignOrchestrationAgents(input) {
      const task = tasks.get(input.taskId);
      if (!task || task.status !== "open") return { ok: false, reason: "TASK_NOT_OPEN" };
      assignments.push(
        { task_id: input.taskId, agent_id: input.scoutAgentId, role: "scout", status: "active" },
        { task_id: input.taskId, agent_id: input.analystAgentId, role: "analyst", status: "active" },
        { task_id: input.taskId, agent_id: input.auditorAgentId, role: "auditor", status: "active" }
      );
      task.status = "assigned";
      return { ok: true };
    },
    async updateTaskStatus(taskId: string, status: TaskStatus, result?: Record<string, unknown> | null) {
      const task = tasks.get(taskId);
      if (!task) return false;
      task.status = status;
      if (result !== undefined) results.set(taskId, result);
      return true;
    },
    async completeAssignments(taskId) {
      for (const a of assignments) {
        if (a.task_id === taskId && a.status === "active") a.status = "completed";
      }
    },
    async recordCoordinatorMessage(input) {
      messages.push({
        task_id: input.taskId,
        sender_agent_id: input.senderAgentId,
        message_type: input.messageType,
        content: input.content,
      });
    },
    async recordAuditEvent(e) {
      audits.push(e);
    },
  };

  return { repo, tasks, assignments, messages, results, audits };
}

function makeMockLlm(onCall: (role: string, userContent: string) => { ok: true; content: string } | { ok: false; code: "TIMEOUT" | "PROVIDER_ERROR" }): LlmCompletionFn {
  return async (req) => {
    const sys = req.messages[0]?.content ?? "";
    const role = sys.includes("You are Scout")
      ? "scout"
      : sys.includes("You are Analyst")
        ? "analyst"
        : "auditor";
    const userContent = req.messages[1]?.content ?? "";
    const out = onCall(role, userContent);
    if (!out.ok) {
      return { ok: false, code: out.code, message: "mock failure" };
    }
    return {
      ok: true,
      latencyMs: 5,
      data: {
        id: "mock-id",
        model: "openai/gpt-4o-mini",
        choices: [{ index: 0, message: { role: "assistant", content: out.content } }],
      },
    };
  };
}

describe("Phase 2.4 agent discovery & task orchestration", () => {
  let state: ReturnType<typeof createInMemoryTaskRepo>;

  beforeEach(() => {
    state = createInMemoryTaskRepo([
      SCOUT_AGENT,
      ANALYST_AGENT,
      AUDITOR_AGENT,
      {
        ...SCOUT_AGENT,
        id: "a1000000-0000-4000-8000-000000000099",
        status: "revoked",
        trust_score: 100,
      },
      {
        ...AUDITOR_AGENT,
        id: "a1000000-0000-4000-8000-000000000098",
        owner_id: OTHER_USER_ID,
        visibility: "private",
        trust_score: 100,
      },
      {
        ...ANALYST_AGENT,
        id: "a1000000-0000-4000-8000-000000000097",
        trust_score: 100,
        permissions: [
          {
            scope: "task.execute",
            effect: "deny",
            resource_pattern: "*",
            expires_at: null,
            revoked_at: null,
          },
        ],
      },
    ]);
  });

  it("discovers eligible agents, excluding revoked, unauthorized private, and denied-permission agents", () => {
    const res = discoverAgentsForRoles(
      [
        SCOUT_AGENT,
        ANALYST_AGENT,
        AUDITOR_AGENT,
        { ...SCOUT_AGENT, id: "revoked-1", status: "revoked", trust_score: 100 },
        { ...AUDITOR_AGENT, id: "priv-1", owner_id: OTHER_USER_ID, visibility: "private", trust_score: 100 },
        {
          ...ANALYST_AGENT,
          id: "denied-1",
          trust_score: 100,
          permissions: [{ scope: "task.execute", effect: "deny", resource_pattern: "*", expires_at: null, revoked_at: null }],
        },
      ],
      ["feedback.analyze"],
      OWNER_ID,
      FIXED_NOW_MS
    );

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.selected.scout.id).toBe(SCOUT_AGENT.id);
      expect(res.selected.analyst.id).toBe(ANALYST_AGENT.id);
      expect(res.selected.auditor.id).toBe(AUDITOR_AGENT.id);
    }

    const missing = discoverAgentsForRoles([SCOUT_AGENT], ["feedback.audit"], OWNER_ID, FIXED_NOW_MS);
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.missing_roles).toContain("analyst");
      expect(missing.missing_roles).toContain("auditor");
      expect(missing.missing_capabilities).toContain("feedback.audit");
    }
  });

  it("runs Scout -> Analyst -> Auditor sequentially, stores unsigned coordinator messages, and verifies task", async () => {
    const created = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-create",
        body: {
          title: "Q4 Customer Feedback Analysis",
          description: "Users love speed but report login timeouts and confusing billing invoices.",
          required_capabilities: ["feedback.analyze"],
          constraints: { max_themes: 5 },
        },
      },
      state.repo
    );
    expect(created.ok).toBe(true);
    if (!created.ok) return;

    const callOrder: string[] = [];
    const llm = makeMockLlm((role, userContent) => {
      callOrder.push(role);
      if (role === "scout") {
        return {
          ok: true,
          content: JSON.stringify({
            themes: [
              { name: "Login timeouts", summary: "Users hit timeouts during sign-in", evidence: ["login timeouts"] },
            ],
          }),
        };
      }
      if (role === "analyst") {
        expect(userContent).toContain("Login timeouts");
        return {
          ok: true,
          content: JSON.stringify({
            rankings: [
              { theme: "Login timeouts", count: 1, percentage: 100, priority: "high", rationale: "Blocks access" },
            ],
            total_items_analyzed: 1,
          }),
        };
      }
      expect(userContent).toContain("confusing billing invoices");
      expect(userContent).toContain("Login timeouts");
      return {
        ok: true,
        content: JSON.stringify({
          passed: true,
          unsupported_claims: [],
          calculation_issues: [],
          summary: "All findings supported by original feedback.",
        }),
      };
    });

    const run = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created.data.id, requestId: "req-run", nowMs: FIXED_NOW_MS },
      state.repo,
      llm
    );

    expect(run.ok).toBe(true);
    if (run.ok) {
      expect(run.data.status).toBe("verified");
      expect(run.data.result.evidence_signed).toBe(false);
    }
    expect(callOrder).toEqual(["scout", "analyst", "auditor"]);
    expect(state.assignments.length).toBe(3);
    expect(state.assignments.every((a) => a.status === "completed")).toBe(true);
    expect(state.messages.length).toBe(3);
    expect(state.audits.map((a) => a.action)).toEqual([
      "task.created",
      "task.discovery",
      "task.completed",
      "reputation.withheld",
    ]);
  });

  it("stops between agents when cancelled and preserves cancelled terminal state", async () => {
    const created = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-c",
        body: {
          title: "Cancellable Feedback Run",
          description: "Analyze onboarding friction reported by enterprise customers.",
          required_capabilities: ["feedback.analyze"],
        },
      },
      state.repo
    );
    if (!created.ok) throw new Error("expected task");

    const callOrder: string[] = [];
    const llm = makeMockLlm((role) => {
      callOrder.push(role);
      if (role === "scout") {
        // Simulate concurrent user cancellation after Scout finishes
        state.tasks.get(created.data.id)!.status = "cancelled";
        return {
          ok: true,
          content: JSON.stringify({
            themes: [{ name: "Onboarding", summary: "Too many steps", evidence: ["onboarding friction"] }],
          }),
        };
      }
      return { ok: false, code: "PROVIDER_ERROR" };
    });

    const run = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created.data.id, requestId: "req-run-c", nowMs: FIXED_NOW_MS },
      state.repo,
      llm
    );

    expect(run.ok).toBe(false);
    if (!run.ok) expect(run.code).toBe("TASK_CANCELLED");
    expect(callOrder).toEqual(["scout"]);
    expect(state.tasks.get(created.data.id)!.status).toBe("cancelled");
  });

  it("marks task disputed on invalid model output or OpenRouter failure, and enforces auth on endpoints", async () => {
    const created = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-f",
        body: {
          title: "Invalid Output Test",
          description: "Check error handling for bad structured model responses.",
          required_capabilities: ["feedback.analyze"],
        },
      },
      state.repo
    );
    if (!created.ok) throw new Error("expected task");

    const badOutput = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created.data.id, requestId: "req-bad-out", nowMs: FIXED_NOW_MS },
      state.repo,
      makeMockLlm(() => ({ ok: true, content: "not json at all" }))
    );
    expect(badOutput.ok).toBe(false);
    if (!badOutput.ok) expect(badOutput.status).toBe(502);
    expect(state.tasks.get(created.data.id)!.status).toBe("disputed");

    const created2 = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-f2",
        body: {
          title: "Provider Timeout Test",
          description: "Check error handling when OpenRouter times out.",
          required_capabilities: ["feedback.analyze"],
        },
      },
      state.repo
    );
    if (!created2.ok) throw new Error("expected task 2");

    const unauthorizedRun = await runTaskOrchestration(
      { actorUserId: OTHER_USER_ID, taskId: created2.data.id, requestId: "req-unauth" },
      state.repo
    );
    expect(unauthorizedRun.ok).toBe(false);
    if (!unauthorizedRun.ok) expect(unauthorizedRun.status).toBe(403);

    const unauthCancel = await cancelTask(
      { actorUserId: OTHER_USER_ID, taskId: created2.data.id, requestId: "req-unauth-c" },
      state.repo
    );
    expect(unauthCancel.ok).toBe(false);
    if (!unauthCancel.ok) expect(unauthCancel.status).toBe(403);

    const timeoutRes = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created2.data.id, requestId: "req-timeout", nowMs: FIXED_NOW_MS },
      state.repo,
      makeMockLlm(() => ({ ok: false, code: "TIMEOUT" }))
    );
    expect(timeoutRes.ok).toBe(false);
    expect(state.tasks.get(created2.data.id)!.status).toBe("disputed");

    // Unauthenticated API routes reject with 401
    expect(
      (await createTaskRoute(new NextRequest("http://localhost/api/tasks", { method: "POST", body: "{}" }))).status
    ).toBe(401);
    expect(
      (
        await runTaskRoute(new NextRequest(`http://localhost/api/tasks/${created.data.id}/run`, { method: "POST" }), {
          params: Promise.resolve({ taskId: created.data.id }),
        })
      ).status
    ).toBe(401);
    expect(
      (
        await cancelTaskRoute(new NextRequest(`http://localhost/api/tasks/${created.data.id}/cancel`, { method: "POST" }), {
          params: Promise.resolve({ taskId: created.data.id }),
        })
      ).status
    ).toBe(401);
  });

  it("flags unsupported claims from Auditor, records task.audit_flagged, and withholds verified status", async () => {
    const created = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-bw",
        body: {
          title: "Bad Work Audit Task",
          description: "1. Login is slow on mobile. 2. Billing invoices are confusing.",
          required_capabilities: ["feedback.analyze"],
        },
      },
      state.repo
    );
    if (!created.ok) throw new Error("expected task");

    const llm = makeMockLlm((role) => {
      if (role === "scout") {
        return {
          ok: true,
          content: JSON.stringify({
            themes: [{ name: "Database outage", summary: "Fabricated claim", evidence: ["95% database outage"] }],
          }),
        };
      }
      if (role === "analyst") {
        return {
          ok: true,
          content: JSON.stringify({
            rankings: [{ theme: "Database outage", count: 95, percentage: 95, priority: "critical", rationale: "Fabricated" }],
            total_items_analyzed: 100,
          }),
        };
      }
      return {
        ok: true,
        content: JSON.stringify({
          passed: false,
          unsupported_claims: ["95% of customers reported database outages."],
          calculation_issues: ["Only 2 items exist in the original source feedback."],
          summary: "Rejected unsupported outage claim and fabricated denominator.",
        }),
      };
    });

    const run = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created.data.id, requestId: "req-bw-run", nowMs: FIXED_NOW_MS },
      state.repo,
      llm
    );

    expect(run.ok).toBe(true);
    if (run.ok) {
      expect(run.data.status).toBe("submitted");
      expect(run.data.result.auditor.passed).toBe(false);
      expect(run.data.result.auditor.unsupported_claims).toContain("95% of customers reported database outages.");
    }
    expect(state.audits.some((a) => a.action === "task.audit_flagged" && a.outcome === "denied")).toBe(true);
    expect(state.audits.some((a) => a.action === "reputation.withheld")).toBe(true);
  });

  it("prevents concurrent finalization from overwriting a cancelled task", async () => {
    const created = await createTask(
      {
        actorUserId: OWNER_ID,
        requestId: "req-race",
        body: {
          title: "Race Cancel Task",
          description: "Test conditional finalization when cancelled concurrently.",
          required_capabilities: ["feedback.analyze"],
        },
      },
      state.repo
    );
    if (!created.ok) throw new Error("expected task");

    const origUpdate = state.repo.updateTaskStatus;
    state.repo.updateTaskStatus = async (taskId, status, result) => {
      const t = state.tasks.get(taskId);
      if (t?.status === "cancelled" && status !== "cancelled") return false;
      return origUpdate(taskId, status, result);
    };

    const llm = makeMockLlm((role) => {
      if (role === "scout") {
        return {
          ok: true,
          content: JSON.stringify({
            themes: [{ name: "Speed", summary: "Slow", evidence: ["conditional finalization"] }],
          }),
        };
      }
      if (role === "analyst") {
        return {
          ok: true,
          content: JSON.stringify({
            rankings: [{ theme: "Speed", count: 1, percentage: 100, priority: "medium", rationale: "Test" }],
            total_items_analyzed: 1,
          }),
        };
      }
      // Simulate cancellation winning the race during finalization
      state.tasks.get(created.data.id)!.status = "cancelled";
      return {
        ok: true,
        content: JSON.stringify({
          passed: true,
          unsupported_claims: [],
          calculation_issues: [],
          summary: "OK",
        }),
      };
    });

    const run = await runTaskOrchestration(
      { actorUserId: OWNER_ID, taskId: created.data.id, requestId: "req-race-run", nowMs: FIXED_NOW_MS },
      state.repo,
      llm
    );

    expect(run.ok).toBe(false);
    if (!run.ok) expect(run.code).toBe("TASK_CANCELLED");
    expect(state.tasks.get(created.data.id)!.status).toBe("cancelled");
    expect(state.assignments.every((a) => a.status === "active")).toBe(true);
    expect(state.audits.some((a) => a.action === "task.cancelled_during_run")).toBe(true);
  });
});
