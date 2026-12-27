import "server-only";

import { randomBytes } from "node:crypto";
import {
  formatKeyFingerprint,
} from "@/lib/crypto/redaction";
import {
  parseEd25519PublicKeyPem,
  sha256Hex,
  verifyCanonicalEnvelopeSignature,
} from "@/lib/crypto/ed25519";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type { AgentStatus, KeyStatus } from "@/types/database";
import {
  SAFE_REQUEST_ID_RE,
  keyPopVerifyBodySchema,
  keyRegistrationBodySchema,
  type KeyPopVerifyBody,
  type KeyRegistrationBody,
} from "./schemas";

export const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
export const MAX_POP_CLOCK_SKEW_SECONDS = 120; // ±2 minutes

export interface AgentSummaryRecord {
  id: string;
  owner_id: string;
  status: AgentStatus;
  archived_at: string | null;
}

export interface AgentKeyRecord {
  id: string;
  agent_id: string;
  key_id: string;
  key_version: number;
  algorithm: "ed25519" | "ecdsa_p256";
  public_key_pem: string;
  key_fingerprint: string;
  status: KeyStatus;
  expires_at: string | null;
}

export interface KeyChallengeRecord {
  id: string;
  agent_key_id: string;
  challenge_hash: string;
  expires_at: string;
  used_at: string | null;
}

export interface AuditEventPayload {
  actor_profile_id: string;
  actor_agent_id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: "allowed" | "denied" | "error";
  request_id: string;
  metadata: Record<string, string | number | boolean | null>;
}

export interface SecurityEventPayload {
  agent_id: string;
  profile_id: string;
  event_type: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  summary: string;
  details: Record<string, string | number | boolean | null>;
}

export type ActivationOutcome =
  | {
      ok: true;
      key_id: string;
      key_version: number;
      verified_at: string;
    }
  | {
      ok: false;
      reason:
        | "UNAUTHORIZED"
        | "AGENT_INACTIVE"
        | "KEY_NOT_FOUND"
        | "KEY_NOT_PENDING"
        | "KEY_EXPIRED"
        | "CHALLENGE_NOT_FOUND"
        | "CHALLENGE_ALREADY_USED"
        | "CHALLENGE_EXPIRED"
        | "INTERNAL_ERROR";
    };

export type RegistrationOutcome =
  | { ok: true; key: AgentKeyRecord }
  | {
      ok: false;
      code:
        | "CONFLICT"
        | "UNAUTHORIZED"
        | "AGENT_INACTIVE"
        | "INVALID_EXPIRATION"
        | "INTERNAL_ERROR";
    };

export interface KeyServiceRepository {
  getAgent(agentId: string): Promise<AgentSummaryRecord | null>;
  getKeyById(agentId: string, keyId: string): Promise<AgentKeyRecord | null>;
  createPendingKeyAndChallenge(input: {
    actorProfileId: string;
    agentId: string;
    keyId: string;
    algorithm: "ed25519";
    publicKeyPem: string;
    keyFingerprint: string;
    expiresAt: string | null;
    challengeHash: string;
    challengeExpiresAt: string;
    requestId: string;
  }): Promise<RegistrationOutcome>;
  getChallengeByHash(
    agentKeyId: string,
    challengeHash: string
  ): Promise<KeyChallengeRecord | null>;
  activateKeyFromChallenge(input: {
    actorProfileId: string;
    agentId: string;
    keyId: string;
    challengeHash: string;
    requestId: string;
  }): Promise<ActivationOutcome>;
  recordAuditEvent(event: AuditEventPayload): Promise<void>;
  recordSecurityEvent(event: SecurityEventPayload): Promise<void>;
}

export type ServiceError = {
  ok: false;
  status: 400 | 401 | 403 | 404 | 409 | 500;
  code: string;
  message: string;
};

export type RegisterKeyResult =
  | {
      ok: true;
      data: {
        key_id: string;
        key_version: number;
        algorithm: "ed25519";
        fingerprint_short: string;
        status: "pending";
        expires_at: string | null;
        challenge: string;
        challenge_expires_at: string;
      };
    }
  | ServiceError;

export type VerifyPopResult =
  | {
      ok: true;
      data: {
        key_id: string;
        key_version: number;
        status: "active";
        verified_at: string;
      };
    }
  | ServiceError;

function isTimestampWithinSkew(timestampIso: string, nowMs: number): boolean {
  const parsedMs = Date.parse(timestampIso);
  if (Number.isNaN(parsedMs)) return false;
  return Math.abs(nowMs - parsedMs) <= MAX_POP_CLOCK_SKEW_SECONDS * 1000;
}

export async function registerAgentKey(
  params: {
    actorUserId: string;
    agentId: string;
    body: unknown;
    requestId: string;
    nowMs?: number;
  },
  repo: KeyServiceRepository
): Promise<RegisterKeyResult> {
  const parsed = keyRegistrationBodySchema.safeParse(params.body);
  if (!parsed.success) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Invalid key registration payload",
    };
  }

  const input: KeyRegistrationBody = parsed.data;
  const nowMs = params.nowMs ?? Date.now();

  if (input.expires_at) {
    const expMs = Date.parse(input.expires_at);
    if (Number.isNaN(expMs) || expMs <= nowMs) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_EXPIRATION",
        message: "expires_at must be a valid future UTC timestamp",
      };
    }
  }

  // Strictly validate SPKI Ed25519 public key (rejects private keys, non-Ed25519, malformed PEM)
  let validatedKey;
  try {
    validatedKey = parseEd25519PublicKeyPem(input.public_key_pem);
  } catch (err) {
    const isPrivateKey =
      err instanceof Error && /Private key/i.test(err.message);
    if (isPrivateKey) {
      return {
        ok: false,
        status: 400,
        code: "PRIVATE_KEY_REJECTED",
        message: "Private key material is strictly prohibited",
      };
    }
    return {
      ok: false,
      status: 400,
      code: "INVALID_PUBLIC_KEY",
      message: "Public key must be a valid Ed25519 SPKI PEM",
    };
  }

  // Authoritative server-side ownership & lifecycle check (never trust client owner_id)
  const agent = await repo.getAgent(params.agentId);
  if (!agent || agent.owner_id !== params.actorUserId) {
    return {
      ok: false,
      status: 403,
      code: "FORBIDDEN",
      message: "Not authorized to manage keys for this agent",
    };
  }

  if (agent.archived_at !== null || agent.status === "revoked") {
    return {
      ok: false,
      status: 409,
      code: "AGENT_INACTIVE",
      message: "Cannot register keys for a revoked or archived agent",
    };
  }

  // Generate CSPRNG 32-byte raw challenge; store ONLY SHA-256 hash in database.
  // Cap challenge expiry so it never exceeds a short-lived key's own expiration.
  const rawChallenge = randomBytes(32);
  const challengeB64Url = rawChallenge.toString("base64url");
  const challengeHash = sha256Hex(rawChallenge);
  const rawChallengeExpiryMs = nowMs + CHALLENGE_TTL_MS;
  const challengeExpiryMs = input.expires_at
    ? Math.min(rawChallengeExpiryMs, Date.parse(input.expires_at))
    : rawChallengeExpiryMs;
  const challengeExpiresAt = new Date(challengeExpiryMs).toISOString();

  const created = await repo.createPendingKeyAndChallenge({
    actorProfileId: params.actorUserId,
    agentId: agent.id,
    keyId: input.key_id,
    algorithm: input.algorithm,
    publicKeyPem: validatedKey.normalizedPem,
    keyFingerprint: validatedKey.fingerprintHex,
    expiresAt: input.expires_at ?? null,
    challengeHash,
    challengeExpiresAt,
    requestId: params.requestId,
  });

  if (!created.ok) {
    switch (created.code) {
      case "CONFLICT":
        return {
          ok: false,
          status: 409,
          code: "KEY_CONFLICT",
          message: "A key with this identifier or fingerprint already exists",
        };
      case "UNAUTHORIZED":
        return {
          ok: false,
          status: 403,
          code: "FORBIDDEN",
          message: "Not authorized to manage keys for this agent",
        };
      case "AGENT_INACTIVE":
        return {
          ok: false,
          status: 409,
          code: "AGENT_INACTIVE",
          message: "Cannot register keys for a revoked or archived agent",
        };
      case "INVALID_EXPIRATION":
        return {
          ok: false,
          status: 400,
          code: "INVALID_EXPIRATION",
          message: "expires_at must be a valid future UTC timestamp",
        };
      default:
        return {
          ok: false,
          status: 500,
          code: "REGISTRATION_FAILED",
          message: "Unable to register agent key",
        };
    }
  }

  // key.registered audit event is persisted atomically inside register_agent_key_with_challenge
  const fingerprintShort = formatKeyFingerprint(created.key.key_fingerprint);

  return {
    ok: true,
    data: {
      key_id: created.key.key_id,
      key_version: created.key.key_version,
      algorithm: "ed25519",
      fingerprint_short: fingerprintShort,
      status: "pending",
      expires_at: created.key.expires_at,
      challenge: challengeB64Url,
      challenge_expires_at: challengeExpiresAt,
    },
  };
}

export async function verifyAgentKeyPossession(
  params: {
    actorUserId: string;
    agentId: string;
    keyId: string;
    body: unknown;
    requestId: string;
    nowMs?: number;
  },
  repo: KeyServiceRepository
): Promise<VerifyPopResult> {
  const parsed = keyPopVerifyBodySchema.safeParse(params.body);
  if (!parsed.success) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Invalid proof-of-possession payload",
    };
  }

  const input: KeyPopVerifyBody = parsed.data;
  const nowMs = params.nowMs ?? Date.now();

  const agent = await repo.getAgent(params.agentId);
  if (!agent || agent.owner_id !== params.actorUserId) {
    return {
      ok: false,
      status: 403,
      code: "FORBIDDEN",
      message: "Not authorized to verify keys for this agent",
    };
  }

  if (agent.archived_at !== null || agent.status === "revoked") {
    return {
      ok: false,
      status: 409,
      code: "AGENT_INACTIVE",
      message: "Cannot activate keys for a revoked or archived agent",
    };
  }

  const keyRow = await repo.getKeyById(agent.id, params.keyId);
  if (!keyRow) {
    return {
      ok: false,
      status: 404,
      code: "KEY_NOT_FOUND",
      message: "Key not found",
    };
  }

  if (keyRow.status !== "pending") {
    return {
      ok: false,
      status: 409,
      code: "KEY_NOT_PENDING",
      message: "Only pending keys can be verified",
    };
  }

  if (keyRow.expires_at && Date.parse(keyRow.expires_at) <= nowMs) {
    return {
      ok: false,
      status: 409,
      code: "KEY_EXPIRED",
      message: "Key has expired before verification",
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

  // Decode raw challenge bytes strictly (32 bytes = 43 unpadded base64url chars)
  const rawChallenge = Buffer.from(input.challenge, "base64url");
  if (
    rawChallenge.length !== 32 ||
    rawChallenge.toString("base64url") !== input.challenge
  ) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_CHALLENGE",
      message: "Challenge encoding is invalid",
    };
  }

  const challengeHash = sha256Hex(rawChallenge);
  const challenge = await repo.getChallengeByHash(keyRow.id, challengeHash);
  if (!challenge) {
    return {
      ok: false,
      status: 401,
      code: "INVALID_CHALLENGE",
      message: "Challenge does not match this key",
    };
  }

  if (challenge.used_at !== null) {
    return {
      ok: false,
      status: 409,
      code: "CHALLENGE_ALREADY_USED",
      message: "Challenge has already been consumed",
    };
  }

  if (Date.parse(challenge.expires_at) <= nowMs) {
    return {
      ok: false,
      status: 409,
      code: "CHALLENGE_EXPIRED",
      message: "Challenge has expired",
    };
  }

  // Verify Ed25519 signature BEFORE consuming challenge so invalid signatures leave challenge usable
  const signatureValid = verifyCanonicalEnvelopeSignature(
    keyRow.public_key_pem,
    {
      version: "tm-ed25519-v1",
      action: "pop.challenge",
      agent_id: agent.id.toLowerCase(),
      key_id: keyRow.key_id,
      key_version: keyRow.key_version,
      task_id: "none",
      message_type: "pop",
      nonce: input.nonce,
      timestamp: input.timestamp,
      payload_hash: challengeHash,
    },
    input.signature
  );

  if (!signatureValid) {
    const [secRes, auditRes] = await Promise.allSettled([
      repo.recordSecurityEvent({
        agent_id: agent.id,
        profile_id: params.actorUserId,
        event_type: "key.pop_failed",
        severity: "medium",
        summary: "Proof-of-possession signature verification failed",
        details: {
          key_id: keyRow.key_id,
          key_version: keyRow.key_version,
        },
      }),
      repo.recordAuditEvent({
        actor_profile_id: params.actorUserId,
        actor_agent_id: agent.id,
        action: "key.verify_failed",
        resource_type: "agent_keys",
        resource_id: keyRow.id,
        outcome: "denied",
        request_id: params.requestId,
        metadata: {
          key_id: keyRow.key_id,
          key_version: keyRow.key_version,
        },
      }),
    ]);

    if (secRes.status === "rejected") {
      logEvidencePersistenceFailure({
        table: "security_events",
        eventType: "key.pop_failed",
        severity: "medium",
        requestId: params.requestId,
        errorCode: "REJECTED",
      });
    }
    if (auditRes.status === "rejected") {
      logEvidencePersistenceFailure({
        table: "audit_events",
        action: "key.verify_failed",
        outcome: "denied",
        requestId: params.requestId,
        errorCode: "REJECTED",
      });
    }

    return {
      ok: false,
      status: 401,
      code: "INVALID_SIGNATURE",
      message: "Signature verification failed",
    };
  }

  // Atomic DB-side challenge consumption + key activation + audit event inside one transaction
  const activation = await repo.activateKeyFromChallenge({
    actorProfileId: params.actorUserId,
    agentId: agent.id,
    keyId: keyRow.key_id,
    challengeHash,
    requestId: params.requestId,
  });

  if (!activation.ok) {
    switch (activation.reason) {
      case "UNAUTHORIZED":
        return {
          ok: false,
          status: 403,
          code: "FORBIDDEN",
          message: "Not authorized to verify keys for this agent",
        };
      case "AGENT_INACTIVE":
        return {
          ok: false,
          status: 409,
          code: "AGENT_INACTIVE",
          message: "Cannot activate keys for a revoked or archived agent",
        };
      case "KEY_NOT_FOUND":
        return { ok: false, status: 404, code: "KEY_NOT_FOUND", message: "Key not found" };
      case "KEY_NOT_PENDING":
        return { ok: false, status: 409, code: "KEY_NOT_PENDING", message: "Only pending keys can be verified" };
      case "KEY_EXPIRED":
        return { ok: false, status: 409, code: "KEY_EXPIRED", message: "Key has expired" };
      case "CHALLENGE_ALREADY_USED":
        return { ok: false, status: 409, code: "CHALLENGE_ALREADY_USED", message: "Challenge has already been consumed" };
      case "CHALLENGE_EXPIRED":
        return { ok: false, status: 409, code: "CHALLENGE_EXPIRED", message: "Challenge has expired" };
      case "CHALLENGE_NOT_FOUND":
        return { ok: false, status: 401, code: "INVALID_CHALLENGE", message: "Challenge does not match this key" };
      default:
        return { ok: false, status: 500, code: "ACTIVATION_FAILED", message: "Unable to activate key" };
    }
  }

  return {
    ok: true,
    data: {
      key_id: activation.key_id,
      key_version: activation.key_version,
      status: "active",
      verified_at: activation.verified_at,
    },
  };
}

function sanitizeErrorCode(raw: unknown): string {
  if (typeof raw === "string" && /^[A-Za-z0-9_]{1,32}$/.test(raw)) {
    return raw;
  }
  return "UNKNOWN";
}

function sanitizeRequestId(raw: unknown): string | null {
  if (typeof raw === "string" && SAFE_REQUEST_ID_RE.test(raw)) {
    return raw;
  }
  return null;
}

/**
 * Emits a structured, sanitized server-side log when best-effort evidence
 * persistence fails. Intentionally excludes raw errors, challenges, signatures,
 * public-key PEM blobs, private material, tokens, and request bodies.
 */
export function logEvidencePersistenceFailure(entry: {
  table: "audit_events" | "security_events";
  action?: string;
  eventType?: string;
  outcome?: AuditEventPayload["outcome"];
  severity?: SecurityEventPayload["severity"];
  requestId?: string | null;
  errorCode: unknown;
}): void {
  const safePayload: Record<string, string | null> = {
    event: "evidence_persistence_failed",
    table: entry.table,
    error_code: sanitizeErrorCode(entry.errorCode),
    request_id: sanitizeRequestId(entry.requestId),
  };
  if (entry.action) safePayload.action = entry.action;
  if (entry.eventType) safePayload.event_type = entry.eventType;
  if (entry.outcome) safePayload.outcome = entry.outcome;
  if (entry.severity) safePayload.severity = entry.severity;

  console.error(JSON.stringify(safePayload));
}

const AGENT_KEY_UNIQUE_CONSTRAINTS = [
  "agent_keys_key_id_key",
  "agent_keys_key_fingerprint_key",
] as const;

export function mapRegistrationRpcError(error: {
  code?: string;
  message?: string;
  details?: string;
}): RegistrationOutcome & { ok: false } {
  const message = error.message ?? "";
  if (message.includes("KEY_REGISTRATION_UNAUTHORIZED")) {
    return { ok: false, code: "UNAUTHORIZED" };
  }
  if (message.includes("AGENT_INACTIVE")) {
    return { ok: false, code: "AGENT_INACTIVE" };
  }
  if (message.includes("INVALID_EXPIRATION")) {
    return { ok: false, code: "INVALID_EXPIRATION" };
  }
  if (error.code === "23505") {
    const constraintText = `${message}\n${error.details ?? ""}`;
    if (
      AGENT_KEY_UNIQUE_CONSTRAINTS.some((constraint) =>
        constraintText.includes(`"${constraint}"`)
      )
    ) {
      return { ok: false, code: "CONFLICT" };
    }
  }
  return { ok: false, code: "INTERNAL_ERROR" };
}

function mapRpcErrorToReason(message: string): ActivationOutcome & { ok: false } {
  const known = [
    "KEY_ACTIVATION_UNAUTHORIZED",
    "AGENT_INACTIVE",
    "KEY_NOT_FOUND",
    "KEY_NOT_PENDING",
    "KEY_EXPIRED",
    "CHALLENGE_NOT_FOUND",
    "CHALLENGE_ALREADY_USED",
    "CHALLENGE_EXPIRED",
  ] as const;

  for (const code of known) {
    if (message.includes(code)) {
      return {
        ok: false,
        reason: code === "KEY_ACTIVATION_UNAUTHORIZED" ? "UNAUTHORIZED" : code,
      };
    }
  }
  return { ok: false, reason: "INTERNAL_ERROR" };
}

/**
 * Production Supabase repository backed strictly by the server-only admin client.
 * Never expose this instance or its credentials to Client Components.
 */
export function createSupabaseKeyRepository(
  admin: ReturnType<typeof createSupabaseAdminClient> = createSupabaseAdminClient()
): KeyServiceRepository {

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

    async getKeyById(agentId, keyId) {
      const { data, error } = await admin
        .from("agent_keys")
        .select("id, agent_id, key_id, key_version, algorithm, public_key_pem, key_fingerprint, status, expires_at")
        .eq("agent_id", agentId)
        .eq("key_id", keyId)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async createPendingKeyAndChallenge(input) {
      const { data, error } = await admin.rpc(
        "register_agent_key_with_challenge",
        {
          p_actor_profile_id: input.actorProfileId,
          p_agent_id: input.agentId,
          p_key_id: input.keyId,
          p_algorithm: input.algorithm,
          p_public_key_pem: input.publicKeyPem,
          p_key_fingerprint: input.keyFingerprint,
          p_expires_at: input.expiresAt,
          p_challenge_hash: input.challengeHash,
          p_challenge_expires_at: input.challengeExpiresAt,
          p_request_id: input.requestId,
        }
      );

      if (error) {
        return mapRegistrationRpcError(error);
      }

      const row = Array.isArray(data) ? data[0] : null;
      if (!row) {
        return { ok: false, code: "INTERNAL_ERROR" };
      }

      return {
        ok: true,
        key: {
          id: row.registered_id,
          agent_id: input.agentId,
          key_id: row.registered_key_id,
          key_version: row.registered_key_version,
          algorithm: row.registered_algorithm,
          public_key_pem: input.publicKeyPem,
          key_fingerprint: row.registered_key_fingerprint,
          status: row.registered_status,
          expires_at: row.registered_expires_at,
        },
      };
    },

    async getChallengeByHash(agentKeyId, challengeHash) {
      const { data, error } = await admin
        .from("key_challenges")
        .select("id, agent_key_id, challenge_hash, expires_at, used_at")
        .eq("agent_key_id", agentKeyId)
        .eq("challenge_hash", challengeHash)
        .maybeSingle();
      if (error || !data) return null;
      return data;
    },

    async activateKeyFromChallenge(input) {
      const { data, error } = await admin.rpc(
        "activate_agent_key_from_challenge",
        {
          p_actor_profile_id: input.actorProfileId,
          p_agent_id: input.agentId,
          p_key_id: input.keyId,
          p_challenge_hash: input.challengeHash,
          p_request_id: input.requestId,
        }
      );

      if (error) {
        return mapRpcErrorToReason(error.message ?? "");
      }

      const row = Array.isArray(data) ? data[0] : null;
      if (!row) {
        return { ok: false, reason: "INTERNAL_ERROR" };
      }

      return {
        ok: true,
        key_id: row.activated_key_id,
        key_version: row.activated_key_version,
        verified_at: row.activated_at,
      };
    },

    async recordAuditEvent(event) {
      // audit_events.Insert is `never` on the client Database type so browser/SSR clients
      // cannot type-check inserts. This repository runs exclusively on the server-only admin client.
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
