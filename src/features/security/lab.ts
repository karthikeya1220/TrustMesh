import "server-only";

import { randomBytes, sign } from "node:crypto";
import {
  submitSignedAgentMessage,
  type MessageServiceRepository,
} from "@/features/messages/service";
import {
  runTaskOrchestration,
  type TaskServiceRepository,
} from "@/features/tasks/orchestrator";
import { serializeCanonicalEnvelope } from "@/lib/crypto/canonical";
import { sha256Hex } from "@/lib/crypto/ed25519";

export interface SecurityLabAttackResult {
  attack: "impersonation" | "replay" | "unauthorized_task_access";
  blocked: boolean;
  status: number;
  code: string;
  first_status?: number;
  summary: string;
}

/**
 * Executes real Security Lab attacks against the actual messaging and
 * orchestration authorization layers. Never returns hardcoded mock outcomes.
 */
export async function runSecurityLabAttack(
  params:
    | {
        attack: "impersonation";
        actorUserId: string;
        taskId: string;
        agentId: string;
        keyId: string;
        keyVersion: number;
        attackerPrivateKeyPem: string;
        requestId: string;
        nowMs?: number;
      }
    | {
        attack: "replay";
        actorUserId: string;
        taskId: string;
        agentId: string;
        keyId: string;
        keyVersion: number;
        validPrivateKeyPem: string;
        requestId: string;
        nowMs?: number;
      }
    | {
        attack: "unauthorized_task_access";
        attackerUserId: string;
        targetTaskId: string;
        requestId: string;
      },
  deps: {
    messageRepo?: MessageServiceRepository;
    taskRepo?: TaskServiceRepository;
  }
): Promise<SecurityLabAttackResult> {
  if (params.attack === "unauthorized_task_access") {
    if (!deps.taskRepo) {
      throw new Error("taskRepo is required for unauthorized_task_access");
    }
    const res = await runTaskOrchestration(
      {
        actorUserId: params.attackerUserId,
        taskId: params.targetTaskId,
        requestId: params.requestId,
      },
      deps.taskRepo
    );
    return {
      attack: "unauthorized_task_access",
      blocked: !res.ok && (res.status === 403 || res.status === 404),
      status: res.ok ? 200 : res.status,
      code: res.ok ? "ALLOWED" : res.code,
      summary: res.ok
        ? "UNEXPECTED: attacker executed target task"
        : `Blocked unauthorized task access with ${res.status} (${res.code}).`,
    };
  }

  if (!deps.messageRepo) {
    throw new Error("messageRepo is required for messaging security lab attacks");
  }

  const nowMs = params.nowMs ?? Date.now();
  const timestamp = new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, "Z");
  const nonce = randomBytes(24).toString("base64url");
  const content =
    params.attack === "impersonation"
      ? "Security Lab impersonation attempt"
      : "Security Lab replay verification message";
  const payloadHash = sha256Hex(content);

  const privateKey =
    params.attack === "impersonation"
      ? params.attackerPrivateKeyPem
      : params.validPrivateKeyPem;

  const frame = serializeCanonicalEnvelope({
    version: "tm-ed25519-v1",
    action: "message.submit",
    agent_id: params.agentId.toLowerCase(),
    key_id: params.keyId,
    key_version: params.keyVersion,
    task_id: params.taskId.toLowerCase(),
    message_type: "status",
    nonce,
    timestamp,
    payload_hash: payloadHash,
  });

  const body = {
    key_id: params.keyId,
    key_version: params.keyVersion,
    message_type: "status" as const,
    content,
    nonce,
    timestamp,
    payload_hash: payloadHash,
    signature: sign(null, frame, privateKey).toString("base64url"),
  };

  if (params.attack === "impersonation") {
    const res = await submitSignedAgentMessage(
      {
        actorUserId: params.actorUserId,
        taskId: params.taskId,
        agentId: params.agentId,
        body,
        requestId: params.requestId,
        nowMs,
      },
      deps.messageRepo
    );
    return {
      attack: "impersonation",
      blocked: !res.ok && res.code === "INVALID_SIGNATURE",
      status: res.ok ? 201 : res.status,
      code: res.ok ? "ALLOWED" : res.code,
      summary: res.ok
        ? "UNEXPECTED: forged signature accepted"
        : `Blocked forged signature with ${res.status} (${res.code}); nonce was not consumed.`,
    };
  }

  // Attack B: Replay — first valid request must succeed, second identical request must fail
  const first = await submitSignedAgentMessage(
    {
      actorUserId: params.actorUserId,
      taskId: params.taskId,
      agentId: params.agentId,
      body,
      requestId: `${params.requestId}-1`,
      nowMs,
    },
    deps.messageRepo
  );
  const second = await submitSignedAgentMessage(
    {
      actorUserId: params.actorUserId,
      taskId: params.taskId,
      agentId: params.agentId,
      body,
      requestId: `${params.requestId}-2`,
      nowMs,
    },
    deps.messageRepo
  );

  return {
    attack: "replay",
    blocked: first.ok && !second.ok && second.code === "NONCE_REPLAYED",
    first_status: first.ok ? 201 : first.status,
    status: second.ok ? 201 : second.status,
    code: second.ok ? "ALLOWED" : second.code,
    summary:
      first.ok && !second.ok
        ? `First submission accepted (201); replay blocked with ${second.status} (${second.code}).`
        : "Unexpected replay test outcome.",
  };
}
