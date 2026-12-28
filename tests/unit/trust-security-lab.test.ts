import { generateKeyPairSync } from "node:crypto";
import { NextRequest } from "next/server";
import { describe, expect, it } from "vitest";
import { POST as securityLabRoute } from "@/app/api/security-lab/route";
import { GET as agentProfileRoute } from "@/app/api/agents/[agentId]/profile/route";
import { GET as taskAuditRoute } from "@/app/api/tasks/[taskId]/audit/route";
import type {
  AgentKeyRecord,
  AuditEventPayload,
  SecurityEventPayload,
} from "@/features/keys/service";
import type { MessageServiceRepository } from "@/features/messages/service";
import { runSecurityLabAttack } from "@/features/security/lab";
import {
  discoverAgentsForRoles,
  type DiscoveryCandidate,
} from "@/features/tasks/discovery";
import type { TaskServiceRepository } from "@/features/tasks/orchestrator";
import {
  computeReputationMetrics,
  getAuthorizedAgentProfile,
  getAuthorizedTaskAuditTrail,
  type TrustRepository,
} from "@/features/trust/reputation";
import { sha256Hex } from "@/lib/crypto/ed25519";

const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_USER_ID = "22222222-2222-4222-8222-222222222222";
const AGENT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TASK_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const FIXED_NOW_MS = Date.parse("2026-12-27T17:30:00Z");

function makePair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

describe("Phase 2.5 trust, reputation, discovery & security lab", () => {
  it("computes deterministic Bayesian reputation with sample-size confidence", () => {
    expect(computeReputationMetrics(0, 0)).toMatchObject({
      score: 50,
      sample_size: 0,
      confidence: "none",
    });
    expect(computeReputationMetrics(1, 0)).toMatchObject({
      score: 58.33,
      sample_size: 1,
      confidence: "low",
    });
    expect(computeReputationMetrics(5, 0)).toMatchObject({
      score: 75,
      sample_size: 5,
      confidence: "medium",
    });
    expect(computeReputationMetrics(10, 0)).toMatchObject({
      score: 83.33,
      sample_size: 10,
      confidence: "high",
    });
    expect(computeReputationMetrics(1, 1)).toMatchObject({
      score: 50,
      sample_size: 2,
      confidence: "low",
    });
  });

  it("ranks established eligible agent ahead of single-success agent and includes selection reason", () => {
    const rookieScout: DiscoveryCandidate = {
      id: "a0000000-0000-4000-8000-000000000001",
      owner_id: OWNER_ID,
      status: "active",
      visibility: "private",
      archived_at: null,
      trust_score: 100, // Even if raw score looked high, sample size shrinks it to 58.33
      verified_successes: 1,
      verified_failures: 0,
      capabilities: [{ capability_key: "feedback.scout", risk_level: "low", archived_at: null }],
      permissions: [],
    };
    const establishedScout: DiscoveryCandidate = {
      id: "a0000000-0000-4000-8000-000000000002",
      owner_id: OWNER_ID,
      status: "active",
      visibility: "private",
      archived_at: null,
      trust_score: 75,
      verified_successes: 5,
      verified_failures: 0,
      capabilities: [{ capability_key: "feedback.scout", risk_level: "low", archived_at: null }],
      permissions: [],
    };
    const analyst: DiscoveryCandidate = {
      id: "a0000000-0000-4000-8000-000000000003",
      owner_id: OWNER_ID,
      status: "active",
      visibility: "private",
      archived_at: null,
      trust_score: 50,
      capabilities: [{ capability_key: "feedback.quantify", risk_level: "low", archived_at: null }],
      permissions: [],
    };
    const auditor: DiscoveryCandidate = {
      id: "a0000000-0000-4000-8000-000000000004",
      owner_id: OWNER_ID,
      status: "active",
      visibility: "private",
      archived_at: null,
      trust_score: 50,
      capabilities: [{ capability_key: "feedback.audit", risk_level: "low", archived_at: null }],
      permissions: [],
    };

    const res = discoverAgentsForRoles(
      [rookieScout, establishedScout, analyst, auditor],
      ["feedback.analyze"],
      OWNER_ID,
      FIXED_NOW_MS
    );

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.selected.scout.id).toBe(establishedScout.id);
      const scoutDecision = res.decisions.find((d) => d.role === "scout")!;
      expect(scoutDecision.trust_score).toBe(75);
      expect(scoutDecision.sample_size).toBe(5);
      expect(scoutDecision.confidence).toBe("medium");
      expect(scoutDecision.reason).toContain("n=5");
    }
  });

  it("enforces privacy on agent profiles and task audit trails", async () => {
    const mockRepo: TrustRepository = {
      async awardVerifiedReputation() {
        return { ok: false, code: "RECEIPT_NOT_APPROVED" };
      },
      async getAgentProfileData() {
        return {
          agent: {
            id: AGENT_ID,
            owner_id: OWNER_ID,
            slug: "private-scout",
            display_name: "Private Scout",
            summary: "Scout summary",
            category: "analysis",
            status: "active",
            visibility: "private",
            trust_score: 58.33,
            archived_at: null,
          },
          capabilities: [{ capability_key: "feedback.scout", risk_level: "low", archived_at: null }],
          permissions: [{ scope: "task.execute", effect: "allow", resource_pattern: "tasks/*", expires_at: null, revoked_at: null }],
          reputation_events: [
            {
              id: "r1",
              source_type: "receipt_approved",
              source_id: "rc1",
              delta: 8.33,
              score_after: 58.33,
              reason: "Verified receipt approved",
              created_at: "2026-12-27T17:00:00Z",
            },
          ],
          completed_assignments: [
            {
              task_id: TASK_ID,
              task_created_by: OWNER_ID,
              task_visibility: "private",
              role: "scout",
              status: "completed",
              updated_at: "2026-12-27T17:00:00Z",
            },
          ],
        };
      },
      async getTaskOwner() {
        return { id: TASK_ID, created_by: OWNER_ID };
      },
      async getTaskAuditTrail() {
        return [
          {
            id: "a1",
            action: "task.created",
            outcome: "allowed",
            actor_profile_id: OWNER_ID,
            actor_agent_id: null,
            resource_type: "tasks",
            resource_id: TASK_ID,
            request_id: "req-1",
            metadata: {},
            created_at: "2026-12-27T17:00:00Z",
          },
        ];
      },
    };

    const otherProfile = await getAuthorizedAgentProfile({ actorUserId: OTHER_USER_ID, agentId: AGENT_ID }, mockRepo);
    expect(otherProfile.ok).toBe(false);
    if (!otherProfile.ok) expect(otherProfile.status).toBe(403);

    const ownerProfile = await getAuthorizedAgentProfile({ actorUserId: OWNER_ID, agentId: AGENT_ID }, mockRepo);
    expect(ownerProfile.ok).toBe(true);
    if (ownerProfile.ok) {
      expect(ownerProfile.data.reputation.score).toBe(58.33);
      expect(ownerProfile.data.reputation.confidence).toBe("low");
      expect(ownerProfile.data.active_permissions?.length).toBe(1);
    }

    const otherAudit = await getAuthorizedTaskAuditTrail({ actorUserId: OTHER_USER_ID, taskId: TASK_ID }, mockRepo);
    expect(otherAudit.ok).toBe(false);
    if (!otherAudit.ok) expect(otherAudit.status).toBe(403);

    const ownerAudit = await getAuthorizedTaskAuditTrail({ actorUserId: OWNER_ID, taskId: TASK_ID }, mockRepo);
    expect(ownerAudit.ok).toBe(true);
    if (ownerAudit.ok) expect(ownerAudit.data.events.length).toBe(1);
  });

  it("executes all three Security Lab attacks against real handlers without mock outcomes", async () => {
    const validPair = makePair();
    const attackerPair = makePair();
    const nonces = new Set<string>();
    const messages: string[] = [];
    const secEvents: SecurityEventPayload[] = [];
    const audits: AuditEventPayload[] = [];

    const keyRow: AgentKeyRecord = {
      id: "e1",
      agent_id: AGENT_ID,
      key_id: "lab-key-01",
      key_version: 1,
      algorithm: "ed25519",
      public_key_pem: validPair.publicKey,
      key_fingerprint: sha256Hex(validPair.publicKey),
      status: "active",
      expires_at: "2027-12-27T17:00:00Z",
    };

    const msgRepo: MessageServiceRepository = {
      async getAgent() {
        return { id: AGENT_ID, owner_id: OWNER_ID, status: "active", archived_at: null };
      },
      async getTask() {
        return { id: TASK_ID, status: "in_progress", archived_at: null };
      },
      async getAssignment() {
        return { task_id: TASK_ID, agent_id: AGENT_ID, status: "active" };
      },
      async getKeyByVersion() {
        return keyRow;
      },
      async persistSignedMessage(input) {
        const nk = `${input.agentId}:${input.nonce}`;
        if (nonces.has(nk)) return { ok: false, reason: "NONCE_REPLAYED" };
        nonces.add(nk);
        messages.push(input.content);
        return {
          ok: true,
          data: {
            message_id: "m1",
            task_id: input.taskId,
            sender_agent_id: input.agentId,
            message_type: input.messageType,
            signed_by_key_id: input.keyId,
            signed_key_version: input.keyVersion,
            verification_status: "verified_agent",
            created_at: "2026-12-27T17:30:00Z",
          },
        };
      },
      async recordAuditEvent(e) {
        audits.push(e);
      },
      async recordSecurityEvent(e) {
        secEvents.push(e);
      },
    };

    const taskRepo = {
      async getTask() {
        return {
          id: TASK_ID,
          created_by: OWNER_ID,
          title: "Private Task",
          description: "Sensitive data",
          status: "open" as const,
          visibility: "private" as const,
          priority: "medium" as const,
          required_capabilities: ["feedback.analyze"],
          constraints: {},
          archived_at: null,
        };
      },
    } as unknown as TaskServiceRepository;

    // Attack A: Impersonation
    const imp = await runSecurityLabAttack(
      {
        attack: "impersonation",
        actorUserId: OWNER_ID,
        taskId: TASK_ID,
        agentId: AGENT_ID,
        keyId: "lab-key-01",
        keyVersion: 1,
        attackerPrivateKeyPem: attackerPair.privateKey,
        requestId: "lab-imp",
        nowMs: FIXED_NOW_MS,
      },
      { messageRepo: msgRepo }
    );
    expect(imp.blocked).toBe(true);
    expect(imp.code).toBe("INVALID_SIGNATURE");
    expect(messages.length).toBe(0);
    expect(nonces.size).toBe(0);
    expect(secEvents.some((e) => e.event_type === "message.signature_failed")).toBe(true);

    // Attack B: Replay
    const replay = await runSecurityLabAttack(
      {
        attack: "replay",
        actorUserId: OWNER_ID,
        taskId: TASK_ID,
        agentId: AGENT_ID,
        keyId: "lab-key-01",
        keyVersion: 1,
        validPrivateKeyPem: validPair.privateKey,
        requestId: "lab-rep",
        nowMs: FIXED_NOW_MS,
      },
      { messageRepo: msgRepo }
    );
    expect(replay.blocked).toBe(true);
    expect(replay.first_status).toBe(201);
    expect(replay.code).toBe("NONCE_REPLAYED");
    expect(messages.length).toBe(1);
    expect(secEvents.some((e) => e.event_type === "message.nonce_replayed")).toBe(true);

    // Attack C: Unauthorized task access
    const unauth = await runSecurityLabAttack(
      {
        attack: "unauthorized_task_access",
        attackerUserId: OTHER_USER_ID,
        targetTaskId: TASK_ID,
        requestId: "lab-unauth",
      },
      { taskRepo }
    );
    expect(unauth.blocked).toBe(true);
    expect(unauth.status).toBe(403);

    // Unauthenticated routes reject with 401
    expect(
      (await securityLabRoute(new NextRequest("http://localhost/api/security-lab", { method: "POST", body: "{}" }))).status
    ).toBe(401);
    expect(
      (
        await agentProfileRoute(new NextRequest(`http://localhost/api/agents/${AGENT_ID}/profile`), {
          params: Promise.resolve({ agentId: AGENT_ID }),
        })
      ).status
    ).toBe(401);
    expect(
      (
        await taskAuditRoute(new NextRequest(`http://localhost/api/tasks/${TASK_ID}/audit`), {
          params: Promise.resolve({ taskId: TASK_ID }),
        })
      ).status
    ).toBe(401);
  });

  it("blocks fake review attempts and rejects bad work via the Security Lab", async () => {
    const mockTrustRepo: TrustRepository = {
      async awardVerifiedReputation(input) {
        if (input.actorProfileId === OWNER_ID) {
          return { ok: false, code: "SELF_VERIFICATION_FORBIDDEN" };
        }
        return { ok: false, code: "REVIEWER_NOT_TASK_OWNER" };
      },
      async getAgentProfileData() {
        throw new Error("unused");
      },
      async getTaskOwner() {
        return null;
      },
      async getTaskAuditTrail() {
        return [];
      },
    };

    const fakeSelf = await runSecurityLabAttack(
      {
        attack: "fake_review",
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        receiptId: "d0000000-0000-4000-8000-000000000001",
        requestId: "lab-fr-1",
      },
      { trustRepo: mockTrustRepo }
    );
    expect(fakeSelf.blocked).toBe(true);
    expect(fakeSelf.status).toBe(403);
    expect(fakeSelf.code).toBe("SELF_VERIFICATION_FORBIDDEN");

    const fakeUnrelated = await runSecurityLabAttack(
      {
        attack: "fake_review",
        actorUserId: OTHER_USER_ID,
        agentId: AGENT_ID,
        receiptId: "d0000000-0000-4000-8000-000000000001",
        requestId: "lab-fr-2",
      },
      { trustRepo: mockTrustRepo }
    );
    expect(fakeUnrelated.blocked).toBe(true);
    expect(fakeUnrelated.status).toBe(403);
    expect(fakeUnrelated.code).toBe("REVIEWER_NOT_TASK_OWNER");

    const badWork = await runSecurityLabAttack(
      {
        attack: "bad_work",
        requestId: "lab-bw-1",
      },
      {
        completeFn: async () => ({
          ok: true,
          latencyMs: 10,
          data: {
            id: "mock-auditor",
            model: "openai/gpt-4o-mini",
            choices: [
              {
                index: 0,
                message: {
                  role: "assistant",
                  content: JSON.stringify({
                    passed: false,
                    unsupported_claims: ["No source feedback mentions database outages or refund demands."],
                    calculation_issues: ["95% figure has no basis in the 3 feedback items."],
                    summary: "Claim rejected as unsupported by original source feedback.",
                  }),
                },
              },
            ],
          },
        }),
      }
    );
    expect(badWork.blocked).toBe(true);
    expect(badWork.status).toBe(422);
    expect(badWork.code).toBe("UNSUPPORTED_CLAIM_REJECTED");
    expect(badWork.details?.reputation_awarded).toBe(false);
  });
});
