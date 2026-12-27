import "server-only";

import {
  logEvidencePersistenceFailure,
  type AgentKeyRecord,
  type AgentSummaryRecord,
  type AuditEventPayload,
  type SecurityEventPayload,
} from "@/features/keys/service";
import {
  sha256Hex,
  verifyCanonicalEnvelopeSignature,
} from "@/lib/crypto/ed25519";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type {
  AssignmentStatus,
  MessageType,
  MessageVerificationStatus,
  TaskStatus,
} from "@/types/database";
import {
  submitSignedMessageBodySchema,
  type AgentMessageType,
  type SubmitSignedMessageBody,
} from "./schemas";

export const MAX_MESSAGE_CLOCK_SKEW_SECONDS = 120; // ±2 minutes

const ACTIVE_TASK_STATUSES = new Set<TaskStatus>([
  "open",
  "assigned",
  "in_progress",
]);
const ELIGIBLE_ASSIGNMENT_STATUSES = new Set<AssignmentStatus>([
  "accepted",
  "active",
]);

export interface TaskSummaryRecord {
  id: string;
  status: TaskStatus;
  archived_at: string | null;
}

export interface TaskAssignmentRecord {
  task_id: string;
  agent_id: string;
  status: AssignmentStatus;
}

export type PersistSignedMessageOutcome =
  | {
      ok: true;
      data: {
        message_id: string;
        task_id: string;
        sender_agent_id: string;
        message_type: MessageType;
        signed_by_key_id: string;
        signed_key_version: number;
        verification_status: MessageVerificationStatus;
        created_at: string;
      };
    }
  | {
      ok: false;
      reason:
        | "UNAUTHORIZED"
        | "AGENT_INACTIVE"
        | "TASK_NOT_FOUND"
        | "TASK_NOT_ACTIVE"
        | "AGENT_NOT_ASSIGNED"
        | "ASSIGNMENT_NOT_ELIGIBLE"
        | "RECIPIENT_NOT_ASSIGNED"
        | "KEY_NOT_FOUND"
        | "KEY_NOT_ACTIVE"
        | "KEY_EXPIRED"
        | "MESSAGE_TYPE_FORBIDDEN"
        | "NONCE_REPLAYED"
        | "INTERNAL_ERROR";
    };

export interface MessageServiceRepository {
  getAgent(agentId: string): Promise<AgentSummaryRecord | null>;
  getTask(taskId: string): Promise<TaskSummaryRecord | null>;
  getAssignment(
    taskId: string,
    agentId: string
  ): Promise<TaskAssignmentRecord | null>;
  getKeyByVersion(
    agentId: string,
    keyId: string,
    keyVersion: number
  ): Promise<AgentKeyRecord | null>;
  persistSignedMessage(input: {
    actorProfileId: string;
    agentId: string;
    keyId: string;
    keyVersion: number;
    taskId: string;
    recipientAgentId: string | null;
    messageType: AgentMessageType;
    content: string;
    nonce: string;
    signedAt: string;
    payloadHash: string;
    signatureB64: string;
    signatureRef: string;
    requestId: string;
  }): Promise<PersistSignedMessageOutcome>;
  recordAuditEvent(event: AuditEventPayload): Promise<void>;
  recordSecurityEvent(event: SecurityEventPayload): Promise<void>;
}

export type SubmitMessageResult =
  | {
      ok: true;
      data: {
        message_id: string;
        task_id: string;
        sender_agent_id: string;
        message_type: MessageType;
        signed_by_key_id: string;
        signed_key_version: number;
        verification_status: MessageVerificationStatus;
        created_at: string;
      };
    }
  | {
      ok: false;
      status: 400 | 401 | 403 | 404 | 409 | 500;
      code: string;
      message: string;
    };

function isTimestampWithinSkew(timestampIso: string, nowMs: number): boolean {
  const parsedMs = Date.parse(timestampIso);
  if (Number.isNaN(parsedMs)) return false;
  return Math.abs(nowMs - parsedMs) <= MAX_MESSAGE_CLOCK_SKEW_SECONDS * 1000;
}

async function recordRejectionEvidence(
  repo: MessageServiceRepository,
  params: {
    actorUserId: string;
    agentId: string;
    taskId: string;
    keyId: string;
    keyVersion: number;
    messageType: AgentMessageType;
    requestId: string;
    reasonCode: string;
    securityEvent?: { eventType: string; severity: SecurityEventPayload["severity"]; summary: string };
  }
): Promise<void> {
  const tasks: Promise<void>[] = [
    repo.recordAuditEvent({
      actor_profile_id: params.actorUserId,
      actor_agent_id: params.agentId,
      action: "message.rejected",
      resource_type: "agent_messages",
      resource_id: null,
      outcome: "denied",
      request_id: params.requestId,
      metadata: {
        task_id: params.taskId,
        key_id: params.keyId,
        key_version: params.keyVersion,
        message_type: params.messageType,
        reason_code: params.reasonCode,
      },
    }),
  ];

  if (params.securityEvent) {
    tasks.push(
      repo.recordSecurityEvent({
        agent_id: params.agentId,
        profile_id: params.actorUserId,
        event_type: params.securityEvent.eventType,
        severity: params.securityEvent.severity,
        summary: params.securityEvent.summary,
        details: {
          task_id: params.taskId,
          key_id: params.keyId,
          key_version: params.keyVersion,
          reason_code: params.reasonCode,
        },
      })
    );
  }

  const results = await Promise.allSettled(tasks);
  if (results[0]?.status === "rejected") {
    logEvidencePersistenceFailure({
      table: "audit_events",
      action: "message.rejected",
      outcome: "denied",
      requestId: params.requestId,
      errorCode: "REJECTED",
    });
  }
  if (params.securityEvent && results[1]?.status === "rejected") {
    logEvidencePersistenceFailure({
      table: "security_events",
      eventType: params.securityEvent.eventType,
      severity: params.securityEvent.severity,
      requestId: params.requestId,
      errorCode: "REJECTED",
    });
  }
}

export async function submitSignedAgentMessage(
  params: {
    actorUserId: string;
    taskId: string;
    agentId: string;
    body: unknown;
    requestId: string;
    nowMs?: number;
  },
  repo: MessageServiceRepository
): Promise<SubmitMessageResult> {
  const parsed = submitSignedMessageBodySchema.safeParse(params.body);
  if (!parsed.success) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Invalid signed message payload",
    };
  }

  const input: SubmitSignedMessageBody = parsed.data;
  const nowMs = params.nowMs ?? Date.now();

  // Verify content digest matches signed payload_hash before any DB writes or nonce consumption
  if (sha256Hex(input.content) !== input.payload_hash) {
    return {
      ok: false,
      status: 400,
      code: "PAYLOAD_HASH_MISMATCH",
      message: "Content hash does not match payload_hash",
    };
  }

  if (!isTimestampWithinSkew(input.timestamp, nowMs)) {
    return {
      ok: false,
      status: 401,
      code: "TIMESTAMP_OUT_OF_RANGE",
      message: "Envelope timestamp is outside the permitted clock-skew window",
    };
  }

  // 1. Agent existence, ownership, and active status
  const agent = await repo.getAgent(params.agentId);
  if (!agent || agent.owner_id !== params.actorUserId) {
    return {
      ok: false,
      status: 403,
      code: "FORBIDDEN",
      message: "Not authorized to send messages for this agent",
    };
  }

  if (agent.archived_at !== null || agent.status !== "active") {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: params.taskId,
      keyId: input.key_id,
      keyVersion: input.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "AGENT_INACTIVE",
    });
    return {
      ok: false,
      status: 409,
      code: "AGENT_INACTIVE",
      message: "Agent must be active and not archived",
    };
  }

  // 2. Task existence and active lifecycle
  const task = await repo.getTask(params.taskId);
  if (!task) {
    return {
      ok: false,
      status: 404,
      code: "TASK_NOT_FOUND",
      message: "Task not found",
    };
  }

  if (task.archived_at !== null || !ACTIVE_TASK_STATUSES.has(task.status)) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: input.key_id,
      keyVersion: input.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "TASK_NOT_ACTIVE",
    });
    return {
      ok: false,
      status: 409,
      code: "TASK_NOT_ACTIVE",
      message: "Task is not accepting agent messages",
    };
  }

  // 3. Task assignment authorization & eligibility
  const assignment = await repo.getAssignment(task.id, agent.id);
  if (!assignment) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: input.key_id,
      keyVersion: input.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "AGENT_NOT_ASSIGNED",
    });
    return {
      ok: false,
      status: 403,
      code: "AGENT_NOT_ASSIGNED",
      message: "Agent is not assigned to this task",
    };
  }

  if (!ELIGIBLE_ASSIGNMENT_STATUSES.has(assignment.status)) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: input.key_id,
      keyVersion: input.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "ASSIGNMENT_NOT_ELIGIBLE",
    });
    return {
      ok: false,
      status: 409,
      code: "ASSIGNMENT_NOT_ELIGIBLE",
      message: "Assignment status does not permit sending messages",
    };
  }

  // 4. Signing key existence, algorithm, active status, and expiration
  const keyRow = await repo.getKeyByVersion(
    agent.id,
    input.key_id,
    input.key_version
  );
  if (!keyRow) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: input.key_id,
      keyVersion: input.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "KEY_NOT_FOUND",
    });
    return {
      ok: false,
      status: 404,
      code: "KEY_NOT_FOUND",
      message: "Signing key not found",
    };
  }

  if (keyRow.algorithm !== "ed25519" || keyRow.status !== "active") {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: keyRow.key_id,
      keyVersion: keyRow.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "KEY_NOT_ACTIVE",
    });
    return {
      ok: false,
      status: 409,
      code: "KEY_NOT_ACTIVE",
      message: "Signing key is not active",
    };
  }

  if (keyRow.expires_at && Date.parse(keyRow.expires_at) <= nowMs) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: keyRow.key_id,
      keyVersion: keyRow.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "KEY_EXPIRED",
    });
    return {
      ok: false,
      status: 409,
      code: "KEY_EXPIRED",
      message: "Signing key has expired",
    };
  }

  // 5. Verify Ed25519 signature over canonical envelope BEFORE consuming nonce
  const signatureValid = verifyCanonicalEnvelopeSignature(
    keyRow.public_key_pem,
    {
      version: "tm-ed25519-v1",
      action: "message.submit",
      agent_id: agent.id.toLowerCase(),
      key_id: keyRow.key_id,
      key_version: keyRow.key_version,
      task_id: task.id.toLowerCase(),
      message_type: input.message_type,
      nonce: input.nonce,
      timestamp: input.timestamp,
      payload_hash: input.payload_hash,
    },
    input.signature
  );

  if (!signatureValid) {
    await recordRejectionEvidence(repo, {
      actorUserId: params.actorUserId,
      agentId: agent.id,
      taskId: task.id,
      keyId: keyRow.key_id,
      keyVersion: keyRow.key_version,
      messageType: input.message_type,
      requestId: params.requestId,
      reasonCode: "INVALID_SIGNATURE",
      securityEvent: {
        eventType: "message.signature_failed",
        severity: "medium",
        summary: "Signed agent message failed Ed25519 verification",
      },
    });
    return {
      ok: false,
      status: 401,
      code: "INVALID_SIGNATURE",
      message: "Signature verification failed",
    };
  }

  const signatureRef = `tm-v1:${keyRow.key_id}:v${keyRow.key_version}:${input.payload_hash.slice(0, 8)}`;

  // 6. Atomic DB persistence: re-validates under row locks + inserts message, nonce, and audit
  const persisted = await repo.persistSignedMessage({
    actorProfileId: params.actorUserId,
    agentId: agent.id,
    keyId: keyRow.key_id,
    keyVersion: keyRow.key_version,
    taskId: task.id,
    recipientAgentId: input.recipient_agent_id ?? null,
    messageType: input.message_type,
    content: input.content,
    nonce: input.nonce,
    signedAt: input.timestamp,
    payloadHash: input.payload_hash,
    signatureB64: input.signature,
    signatureRef,
    requestId: params.requestId,
  });

  if (!persisted.ok) {
    if (persisted.reason === "NONCE_REPLAYED") {
      await recordRejectionEvidence(repo, {
        actorUserId: params.actorUserId,
        agentId: agent.id,
        taskId: task.id,
        keyId: keyRow.key_id,
        keyVersion: keyRow.key_version,
        messageType: input.message_type,
        requestId: params.requestId,
        reasonCode: "NONCE_REPLAYED",
        securityEvent: {
          eventType: "message.nonce_replayed",
          severity: "high",
          summary: "Replayed nonce rejected on signed agent message",
        },
      });
      return {
        ok: false,
        status: 409,
        code: "NONCE_REPLAYED",
        message: "Nonce has already been used",
      };
    }

    switch (persisted.reason) {
      case "UNAUTHORIZED":
        return { ok: false, status: 403, code: "FORBIDDEN", message: "Not authorized to send messages for this agent" };
      case "AGENT_INACTIVE":
        return { ok: false, status: 409, code: "AGENT_INACTIVE", message: "Agent must be active and not archived" };
      case "TASK_NOT_FOUND":
        return { ok: false, status: 404, code: "TASK_NOT_FOUND", message: "Task not found" };
      case "TASK_NOT_ACTIVE":
        return { ok: false, status: 409, code: "TASK_NOT_ACTIVE", message: "Task is not accepting agent messages" };
      case "AGENT_NOT_ASSIGNED":
        return { ok: false, status: 403, code: "AGENT_NOT_ASSIGNED", message: "Agent is not assigned to this task" };
      case "ASSIGNMENT_NOT_ELIGIBLE":
        return { ok: false, status: 409, code: "ASSIGNMENT_NOT_ELIGIBLE", message: "Assignment status does not permit sending messages" };
      case "RECIPIENT_NOT_ASSIGNED":
        return { ok: false, status: 403, code: "RECIPIENT_NOT_ASSIGNED", message: "Recipient agent is not assigned to this task" };
      case "KEY_NOT_FOUND":
        return { ok: false, status: 404, code: "KEY_NOT_FOUND", message: "Signing key not found" };
      case "KEY_NOT_ACTIVE":
        return { ok: false, status: 409, code: "KEY_NOT_ACTIVE", message: "Signing key is not active" };
      case "KEY_EXPIRED":
        return { ok: false, status: 409, code: "KEY_EXPIRED", message: "Signing key has expired" };
      case "MESSAGE_TYPE_FORBIDDEN":
        return { ok: false, status: 403, code: "MESSAGE_TYPE_FORBIDDEN", message: "Message type is not permitted for agent messages" };
      default:
        return { ok: false, status: 500, code: "MESSAGE_PERSIST_FAILED", message: "Unable to persist signed agent message" };
    }
  }

  return { ok: true, data: persisted.data };
}

export function mapMessageRpcError(error: {
  code?: string;
  message?: string;
  details?: string;
}): PersistSignedMessageOutcome & { ok: false } {
  const message = error.message ?? "";
  if (
    error.code === "23505" &&
    `${message}\n${error.details ?? ""}`.includes('"agent_message_nonces_unique"')
  ) {
    return { ok: false, reason: "NONCE_REPLAYED" };
  }

  const known = [
    "MESSAGE_UNAUTHORIZED",
    "AGENT_INACTIVE",
    "TASK_NOT_FOUND",
    "TASK_NOT_ACTIVE",
    "AGENT_NOT_ASSIGNED",
    "ASSIGNMENT_NOT_ELIGIBLE",
    "RECIPIENT_NOT_ASSIGNED",
    "KEY_NOT_FOUND",
    "KEY_NOT_ACTIVE",
    "KEY_EXPIRED",
    "MESSAGE_TYPE_FORBIDDEN",
  ] as const;

  for (const code of known) {
    if (message.includes(code)) {
      return {
        ok: false,
        reason: code === "MESSAGE_UNAUTHORIZED" ? "UNAUTHORIZED" : code,
      };
    }
  }
  return { ok: false, reason: "INTERNAL_ERROR" };
}

/**
 * Production Supabase repository backed strictly by the server-only admin client.
 */
export function createSupabaseMessageRepository(
  admin: ReturnType<typeof createSupabaseAdminClient> = createSupabaseAdminClient()
): MessageServiceRepository {
  return {
    async getAgent(agentId) {
      const { data, error } = await admin
        .from("agents")
        .select("id, owner_id, status, archived_at")
        .eq("id", agentId)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async getTask(taskId) {
      const { data, error } = await admin
        .from("tasks")
        .select("id, status, archived_at")
        .eq("id", taskId)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async getAssignment(taskId, agentId) {
      const { data, error } = await admin
        .from("task_assignments")
        .select("task_id, agent_id, status")
        .eq("task_id", taskId)
        .eq("agent_id", agentId)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async getKeyByVersion(agentId, keyId, keyVersion) {
      const { data, error } = await admin
        .from("agent_keys")
        .select("id, agent_id, key_id, key_version, algorithm, public_key_pem, key_fingerprint, status, expires_at")
        .eq("agent_id", agentId)
        .eq("key_id", keyId)
        .eq("key_version", keyVersion)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async persistSignedMessage(input) {
      const { data, error } = await admin.rpc(
        "submit_signed_agent_message",
        {
          p_actor_profile_id: input.actorProfileId,
          p_agent_id: input.agentId,
          p_key_id: input.keyId,
          p_key_version: input.keyVersion,
          p_task_id: input.taskId,
          p_recipient_agent_id: input.recipientAgentId,
          p_message_type: input.messageType,
          p_content: input.content,
          p_nonce: input.nonce,
          p_signed_at: input.signedAt,
          p_payload_hash: input.payloadHash,
          p_signature_b64: input.signatureB64,
          p_signature_ref: input.signatureRef,
          p_request_id: input.requestId,
        }
      );

      if (error) {
        return mapMessageRpcError(error);
      }

      const row = Array.isArray(data) ? data[0] : null;
      if (!row) {
        return { ok: false, reason: "INTERNAL_ERROR" };
      }

      return {
        ok: true,
        data: {
          message_id: row.message_id,
          task_id: row.out_task_id,
          sender_agent_id: row.out_sender_agent_id,
          message_type: row.out_message_type,
          signed_by_key_id: row.out_signed_by_key_id,
          signed_key_version: row.out_signed_key_version,
          verification_status: row.out_verification_status,
          created_at: row.out_created_at,
        },
      };
    },

    async recordAuditEvent(event) {
      try {
        const result = await (admin as unknown as {
          from: (t: "audit_events") => {
            insert: (row: AuditEventPayload) => Promise<{
              error: { code?: string | null } | null;
            }>;
          };
        })
          .from("audit_events")
          .insert(event);

        if (result?.error) {
          logEvidencePersistenceFailure({
            table: "audit_events",
            action: event.action,
            outcome: event.outcome,
            requestId: event.request_id,
            errorCode: result.error.code,
          });
        }
      } catch {
        logEvidencePersistenceFailure({
          table: "audit_events",
          action: event.action,
          outcome: event.outcome,
          requestId: event.request_id,
          errorCode: "EXCEPTION",
        });
      }
    },

    async recordSecurityEvent(event) {
      try {
        const result = await (admin as unknown as {
          from: (t: "security_events") => {
            insert: (row: SecurityEventPayload) => Promise<{
              error: { code?: string | null } | null;
            }>;
          };
        })
          .from("security_events")
          .insert(event);

        if (result?.error) {
          logEvidencePersistenceFailure({
            table: "security_events",
            eventType: event.event_type,
            severity: event.severity,
            errorCode: result.error.code,
          });
        }
      } catch {
        logEvidencePersistenceFailure({
          table: "security_events",
          eventType: event.event_type,
          severity: event.severity,
          errorCode: "EXCEPTION",
        });
      }
    },
  };
}
