import { generateKeyPairSync, sign } from "node:crypto";
import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it } from "vitest";
import { POST as submitMessageRoute } from "@/app/api/tasks/[taskId]/agents/[agentId]/messages/route";
import type {
  AgentKeyRecord,
  AgentSummaryRecord,
  AuditEventPayload,
  SecurityEventPayload,
} from "@/features/keys/service";
import {
  mapMessageRpcError,
  submitSignedAgentMessage,
  type MessageServiceRepository,
  type TaskAssignmentRecord,
  type TaskSummaryRecord,
} from "@/features/messages/service";
import { serializeCanonicalEnvelope } from "@/lib/crypto/canonical";
import { generateNonce, sha256Hex } from "@/lib/crypto/ed25519";
import { readBoundedJsonBody } from "@/lib/http/safe-json";
import type { MessageType } from "@/types/database";

const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_USER_ID = "22222222-2222-4222-8222-222222222222";
const AGENT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TASK_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const FIXED_NOW_MS = Date.parse("2026-12-27T16:00:00Z");
const FIXED_NOW_ISO = "2026-12-27T16:00:00Z";

function makePair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function createInMemoryMessageRepo(seed: {
  agent: AgentSummaryRecord;
  task: TaskSummaryRecord;
  assignment: TaskAssignmentRecord | null;
  key: AgentKeyRecord;
}) {
  const agents = new Map([[seed.agent.id, seed.agent]]);
  const tasks = new Map([[seed.task.id, seed.task]]);
  const assignments = new Map<string, TaskAssignmentRecord>();
  if (seed.assignment) {
    assignments.set(`${seed.assignment.task_id}:${seed.assignment.agent_id}`, seed.assignment);
  }
  const keys = new Map([[`${seed.key.agent_id}:${seed.key.key_id}:${seed.key.key_version}`, seed.key]]);
  const messages: Array<{ id: string; content: string; message_type: MessageType; nonce: string }> = [];
  const nonces = new Set<string>();
  const audits: AuditEventPayload[] = [];
  const securityEvents: SecurityEventPayload[] = [];

  const repo: MessageServiceRepository = {
    async getAgent(id) {
      return agents.get(id) ?? null;
    },
    async getTask(id) {
      return tasks.get(id) ?? null;
    },
    async getAssignment(taskId, agentId) {
      return assignments.get(`${taskId}:${agentId}`) ?? null;
    },
    async getKeyByVersion(agentId, keyId, keyVersion) {
      return keys.get(`${agentId}:${keyId}:${keyVersion}`) ?? null;
    },
    async persistSignedMessage(input) {
      const nonceKey = `${input.agentId}:${input.nonce}`;
      if (nonces.has(nonceKey)) {
        return { ok: false, reason: "NONCE_REPLAYED" };
      }
      nonces.add(nonceKey);
      const id = `90000000-0000-4000-8000-${String(messages.length + 1).padStart(12, "0")}`;
      messages.push({
        id,
        content: input.content,
        message_type: input.messageType,
        nonce: input.nonce,
      });
      audits.push({
        actor_profile_id: input.actorProfileId,
        actor_agent_id: input.agentId,
        action: "message.accepted",
        resource_type: "agent_messages",
        resource_id: id,
        outcome: "allowed",
        request_id: input.requestId,
        metadata: {
          task_id: input.taskId,
          key_id: input.keyId,
          key_version: input.keyVersion,
          message_type: input.messageType,
          verification_status: "verified_agent",
        },
      });
      return {
        ok: true,
        data: {
          message_id: id,
          task_id: input.taskId,
          sender_agent_id: input.agentId,
          message_type: input.messageType,
          signed_by_key_id: input.keyId,
          signed_key_version: input.keyVersion,
          verification_status: "verified_agent",
          created_at: FIXED_NOW_ISO,
        },
      };
    },
    async recordAuditEvent(e) {
      audits.push(e);
    },
    async recordSecurityEvent(e) {
      securityEvents.push(e);
    },
  };

  return { repo, agents, tasks, assignments, keys, messages, nonces, audits, securityEvents };
}

function buildSignedMessage(params: {
  privateKey: string;
  agentId?: string;
  taskId?: string;
  keyId?: string;
  keyVersion?: number;
  messageType?: "text" | "proposal" | "status" | "evidence_ref";
  content?: string;
  nonce?: string;
  timestamp?: string;
}) {
  const agentId = params.agentId ?? AGENT_ID;
  const taskId = params.taskId ?? TASK_ID;
  const keyId = params.keyId ?? "msg-key-01";
  const keyVersion = params.keyVersion ?? 1;
  const messageType = params.messageType ?? "text";
  const content = params.content ?? "Task update from verified agent";
  const nonce = params.nonce ?? generateNonce(24);
  const timestamp = params.timestamp ?? FIXED_NOW_ISO;
  const payloadHash = sha256Hex(content);

  const bytes = serializeCanonicalEnvelope({
    version: "tm-ed25519-v1",
    action: "message.submit",
    agent_id: agentId,
    key_id: keyId,
    key_version: keyVersion,
    task_id: taskId,
    message_type: messageType,
    nonce,
    timestamp,
    payload_hash: payloadHash,
  });

  return {
    key_id: keyId,
    key_version: keyVersion,
    message_type: messageType,
    content,
    nonce,
    timestamp,
    payload_hash: payloadHash,
    signature: sign(null, bytes, params.privateKey).toString("base64url"),
  };
}

describe("Phase 2.3 authenticated agent messaging", () => {
  let pair: ReturnType<typeof makePair>;
  let state: ReturnType<typeof createInMemoryMessageRepo>;

  beforeEach(() => {
    pair = makePair();
    state = createInMemoryMessageRepo({
      agent: {
        id: AGENT_ID,
        owner_id: OWNER_ID,
        status: "active",
        archived_at: null,
      },
      task: {
        id: TASK_ID,
        status: "in_progress",
        archived_at: null,
      },
      assignment: {
        task_id: TASK_ID,
        agent_id: AGENT_ID,
        status: "active",
      },
      key: {
        id: "e0000000-0000-4000-8000-000000000001",
        agent_id: AGENT_ID,
        key_id: "msg-key-01",
        key_version: 1,
        algorithm: "ed25519",
        public_key_pem: pair.publicKey,
        key_fingerprint: sha256Hex(pair.publicKey),
        status: "active",
        expires_at: "2027-12-27T16:00:00Z",
      },
    });
  });

  it("accepts valid signed messages for all permitted message types and records audit evidence", async () => {
    const types = ["text", "proposal", "status", "evidence_ref"] as const;
    for (const messageType of types) {
      const res = await submitSignedAgentMessage(
        {
          actorUserId: OWNER_ID,
          taskId: TASK_ID,
          agentId: AGENT_ID,
          requestId: `req-${messageType}`,
          nowMs: FIXED_NOW_MS,
          body: buildSignedMessage({
            privateKey: pair.privateKey,
            messageType,
            content: `Payload for ${messageType}`,
          }),
        },
        state.repo
      );
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.data.verification_status).toBe("verified_agent");
        expect(res.data.message_type).toBe(messageType);
        expect(res.data.signed_key_version).toBe(1);
      }
    }

    expect(state.messages.length).toBe(4);
    expect(state.audits.filter((a) => a.action === "message.accepted").length).toBe(4);
    expect(JSON.stringify(state.audits)).not.toContain(pair.privateKey);
  });

  it("rejects invalid signature without consuming nonce, then accepts valid retry with same nonce", async () => {
    const attacker = makePair();
    const sharedNonce = generateNonce(24);
    const badBody = buildSignedMessage({
      privateKey: attacker.privateKey,
      nonce: sharedNonce,
    });

    const failed = await submitSignedAgentMessage(
      {
        actorUserId: OWNER_ID,
        taskId: TASK_ID,
        agentId: AGENT_ID,
        requestId: "req-bad-sig",
        nowMs: FIXED_NOW_MS,
        body: badBody,
      },
      state.repo
    );

    expect(failed.ok).toBe(false);
    if (!failed.ok) {
      expect(failed.status).toBe(401);
      expect(failed.code).toBe("INVALID_SIGNATURE");
    }
    expect(state.nonces.size).toBe(0);
    expect(state.securityEvents.some((e) => e.event_type === "message.signature_failed")).toBe(true);
    expect(state.audits.some((a) => a.action === "message.rejected" && a.metadata.reason_code === "INVALID_SIGNATURE")).toBe(true);

    // Same nonce succeeds once signed with the legitimate key
    const goodRes = await submitSignedAgentMessage(
      {
        actorUserId: OWNER_ID,
        taskId: TASK_ID,
        agentId: AGENT_ID,
        requestId: "req-good-retry",
        nowMs: FIXED_NOW_MS,
        body: buildSignedMessage({
          privateKey: pair.privateKey,
          nonce: sharedNonce,
        }),
      },
      state.repo
    );
    expect(goodRes.ok).toBe(true);

    // Replaying the same nonce now fails with 409 NONCE_REPLAYED
    const replay = await submitSignedAgentMessage(
      {
        actorUserId: OWNER_ID,
        taskId: TASK_ID,
        agentId: AGENT_ID,
        requestId: "req-replay",
        nowMs: FIXED_NOW_MS,
        body: buildSignedMessage({
          privateKey: pair.privateKey,
          nonce: sharedNonce,
        }),
      },
      state.repo
    );
    expect(replay.ok).toBe(false);
    if (!replay.ok) {
      expect(replay.status).toBe(409);
      expect(replay.code).toBe("NONCE_REPLAYED");
    }
    expect(state.securityEvents.some((e) => e.event_type === "message.nonce_replayed")).toBe(true);
  });

  it("enforces agent ownership, assignment, task lifecycle, key status, message type, timestamp, and payload hash", async () => {
    const validBody = buildSignedMessage({ privateKey: pair.privateKey });

    // Unauthorized user
    const wrongOwner = await submitSignedAgentMessage(
      { actorUserId: OTHER_USER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r1", nowMs: FIXED_NOW_MS, body: validBody },
      state.repo
    );
    expect(wrongOwner.ok).toBe(false);
    if (!wrongOwner.ok) expect(wrongOwner.status).toBe(403);

    // Unauthorized message type ("system") and extra forged fields
    const sysMsg = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r2", nowMs: FIXED_NOW_MS, body: { ...validBody, message_type: "system" } },
      state.repo
    );
    expect(sysMsg.ok).toBe(false);
    if (!sysMsg.ok) expect(sysMsg.status).toBe(400);

    const forgedField = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r3", nowMs: FIXED_NOW_MS, body: { ...validBody, verification_status: "verified_agent" } },
      state.repo
    );
    expect(forgedField.ok).toBe(false);
    if (!forgedField.ok) expect(forgedField.status).toBe(400);

    // Payload hash mismatch
    const tampered = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r4", nowMs: FIXED_NOW_MS, body: { ...validBody, content: "tampered" } },
      state.repo
    );
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.code).toBe("PAYLOAD_HASH_MISMATCH");

    // Expired timestamp
    const oldTs = "2026-12-27T15:50:00Z";
    const expired = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r5", nowMs: FIXED_NOW_MS, body: buildSignedMessage({ privateKey: pair.privateKey, timestamp: oldTs }) },
      state.repo
    );
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe("TIMESTAMP_OUT_OF_RANGE");

    // Cancelled / verified task
    state.tasks.get(TASK_ID)!.status = "cancelled";
    const cancelled = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r6", nowMs: FIXED_NOW_MS, body: validBody },
      state.repo
    );
    expect(cancelled.ok).toBe(false);
    if (!cancelled.ok) expect(cancelled.code).toBe("TASK_NOT_ACTIVE");

    state.tasks.get(TASK_ID)!.status = "verified";
    const completed = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r7", nowMs: FIXED_NOW_MS, body: validBody },
      state.repo
    );
    expect(completed.ok).toBe(false);
    if (!completed.ok) expect(completed.code).toBe("TASK_NOT_ACTIVE");
    state.tasks.get(TASK_ID)!.status = "in_progress";

    // Wrong / unassigned task
    state.assignments.clear();
    const unassigned = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r8", nowMs: FIXED_NOW_MS, body: validBody },
      state.repo
    );
    expect(unassigned.ok).toBe(false);
    if (!unassigned.ok) expect(unassigned.code).toBe("AGENT_NOT_ASSIGNED");
    state.assignments.set(`${TASK_ID}:${AGENT_ID}`, { task_id: TASK_ID, agent_id: AGENT_ID, status: "active" });

    // Revoked key
    state.keys.get(`${AGENT_ID}:msg-key-01:1`)!.status = "revoked";
    const revoked = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r9", nowMs: FIXED_NOW_MS, body: validBody },
      state.repo
    );
    expect(revoked.ok).toBe(false);
    if (!revoked.ok) expect(revoked.code).toBe("KEY_NOT_ACTIVE");

    // Unknown key
    const unknown = await submitSignedAgentMessage(
      { actorUserId: OWNER_ID, taskId: TASK_ID, agentId: AGENT_ID, requestId: "r10", nowMs: FIXED_NOW_MS, body: buildSignedMessage({ privateKey: pair.privateKey, keyId: "missing-key" }) },
      state.repo
    );
    expect(unknown.ok).toBe(false);
    if (!unknown.ok) expect(unknown.code).toBe("KEY_NOT_FOUND");

    // Zero messages persisted and zero nonces consumed across all failed cases
    expect(state.messages.length).toBe(0);
    expect(state.nonces.size).toBe(0);
  });

  it("rejects unauthenticated requests, oversized bodies, and maps only explicit nonce constraint", async () => {
    const req = new NextRequest(
      `http://localhost/api/tasks/${TASK_ID}/agents/${AGENT_ID}/messages`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      }
    );
    const res = await submitMessageRoute(req, {
      params: Promise.resolve({ taskId: TASK_ID, agentId: AGENT_ID }),
    });
    expect(res.status).toBe(401);

    const oversized = new Request("http://localhost/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ content: "x".repeat(40_000) }),
    });
    const parsed = await readBoundedJsonBody(oversized, 32 * 1024);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) expect(parsed.status).toBe(413);

    expect(
      mapMessageRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "agent_message_nonces_unique"',
      })
    ).toEqual({ ok: false, reason: "NONCE_REPLAYED" });

    expect(
      mapMessageRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "other_unique"',
      })
    ).toEqual({ ok: false, reason: "INTERNAL_ERROR" });
  });
});
