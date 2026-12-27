import { generateKeyPairSync, sign } from "node:crypto";
import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { POST as registerRoute } from "@/app/api/agents/[agentId]/keys/route";
import { POST as verifyRoute } from "@/app/api/agents/[agentId]/keys/[keyId]/verify/route";
import {
  KEY_POP_USER_GLOBAL_LIMIT,
  KEY_REG_USER_GLOBAL_LIMIT,
  SlidingWindowRateLimiter,
  checkKeyEndpointRateLimit,
} from "@/features/keys/rate-limit";
import { resolveSafeRequestId } from "@/features/keys/schemas";
import {
  createSupabaseKeyRepository,
  logEvidencePersistenceFailure,
  mapRegistrationRpcError,
  registerAgentKey,
  verifyAgentKeyPossession,
  type AgentKeyRecord,
  type AgentSummaryRecord,
  type AuditEventPayload,
  type KeyChallengeRecord,
  type KeyServiceRepository,
  type SecurityEventPayload,
} from "@/features/keys/service";
import { serializeCanonicalEnvelope } from "@/lib/crypto/canonical";
import { generateNonce, sha256Hex } from "@/lib/crypto/ed25519";
import { formatKeyFingerprint } from "@/lib/crypto/redaction";
import { readBoundedJsonBody } from "@/lib/http/safe-json";

const OWNER_ID = "11111111-1111-4111-8111-111111111111";
const OTHER_USER_ID = "22222222-2222-4222-8222-222222222222";
const AGENT_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const FIXED_NOW_MS = Date.parse("2026-12-27T14:30:00Z");
const FIXED_NOW_ISO = "2026-12-27T14:30:00Z";

function makePair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function createInMemoryRepo(initialAgent: AgentSummaryRecord) {
  const agents = new Map<string, AgentSummaryRecord>([
    [initialAgent.id, initialAgent],
  ]);
  const keys = new Map<string, AgentKeyRecord>();
  const challenges = new Map<string, KeyChallengeRecord>();
  const audits: AuditEventPayload[] = [];
  const securityEvents: SecurityEventPayload[] = [];
  const counters = new Map<string, number>();

  const repo: KeyServiceRepository = {
    async getAgent(agentId) {
      return agents.get(agentId) ?? null;
    },
    async getKeyById(agentId, keyId) {
      for (const k of keys.values()) {
        if (k.agent_id === agentId && k.key_id === keyId) return k;
      }
      return null;
    },
    async createPendingKeyAndChallenge(input) {
      for (const k of keys.values()) {
        if (
          k.key_id === input.keyId ||
          k.key_fingerprint === input.keyFingerprint
        ) {
          return { ok: false, code: "CONFLICT" };
        }
      }
      const next = (counters.get(input.agentId) ?? 0) + 1;
      counters.set(input.agentId, next);
      const id = `00000000-0000-4000-8000-${String(next).padStart(12, "0")}`;
      const record: AgentKeyRecord = {
        id,
        agent_id: input.agentId,
        key_id: input.keyId,
        key_version: next,
        algorithm: input.algorithm,
        public_key_pem: input.publicKeyPem,
        key_fingerprint: input.keyFingerprint,
        status: "pending",
        expires_at: input.expiresAt,
      };
      keys.set(id, record);
      challenges.set(input.challengeHash, {
        id: `10000000-0000-4000-8000-${String(next).padStart(12, "0")}`,
        agent_key_id: id,
        challenge_hash: input.challengeHash,
        expires_at: input.challengeExpiresAt,
        used_at: null,
      });
      audits.push({
        actor_profile_id: input.actorProfileId,
        actor_agent_id: input.agentId,
        action: "key.registered",
        resource_type: "agent_keys",
        resource_id: id,
        outcome: "allowed",
        request_id: input.requestId,
        metadata: {
          key_id: record.key_id,
          key_version: record.key_version,
          algorithm: record.algorithm,
          fingerprint_short: formatKeyFingerprint(record.key_fingerprint),
        },
      });
      return { ok: true, key: record };
    },
    async getChallengeByHash(agentKeyId, challengeHash) {
      const c = challenges.get(challengeHash);
      if (!c || c.agent_key_id !== agentKeyId) return null;
      return c;
    },
    async activateKeyFromChallenge(input) {
      const agent = agents.get(input.agentId);
      if (!agent || agent.owner_id !== input.actorProfileId) {
        return { ok: false, reason: "UNAUTHORIZED" };
      }
      if (agent.archived_at !== null || agent.status === "revoked") {
        return { ok: false, reason: "AGENT_INACTIVE" };
      }
      const key = await this.getKeyById(input.agentId, input.keyId);
      if (!key) return { ok: false, reason: "KEY_NOT_FOUND" };
      if (key.status !== "pending") return { ok: false, reason: "KEY_NOT_PENDING" };
      const ch = challenges.get(input.challengeHash);
      if (!ch || ch.agent_key_id !== key.id) {
        return { ok: false, reason: "CHALLENGE_NOT_FOUND" };
      }
      if (ch.used_at !== null) return { ok: false, reason: "CHALLENGE_ALREADY_USED" };
      ch.used_at = FIXED_NOW_ISO;
      key.status = "active";
      audits.push({
        actor_profile_id: input.actorProfileId,
        actor_agent_id: input.agentId,
        action: "key.verified",
        resource_type: "agent_keys",
        resource_id: key.id,
        outcome: "allowed",
        request_id: input.requestId,
        metadata: { key_id: key.key_id, key_version: key.key_version },
      });
      return {
        ok: true,
        key_id: key.key_id,
        key_version: key.key_version,
        verified_at: FIXED_NOW_ISO,
      };
    },
    async recordAuditEvent(e) {
      audits.push(e);
    },
    async recordSecurityEvent(e) {
      securityEvents.push(e);
    },
  };

  return { repo, agents, keys, challenges, audits, securityEvents };
}

function signPop(params: {
  privateKey: string;
  agentId: string;
  keyId: string;
  keyVersion: number;
  challenge: string;
  timestamp?: string;
}) {
  const nonce = generateNonce(24);
  const timestamp = params.timestamp ?? FIXED_NOW_ISO;
  const challengeHash = sha256Hex(Buffer.from(params.challenge, "base64url"));
  const bytes = serializeCanonicalEnvelope({
    version: "tm-ed25519-v1",
    action: "pop.challenge",
    agent_id: params.agentId,
    key_id: params.keyId,
    key_version: params.keyVersion,
    task_id: "none",
    message_type: "pop",
    nonce,
    timestamp,
    payload_hash: challengeHash,
  });
  return {
    challenge: params.challenge,
    nonce,
    timestamp,
    signature: sign(null, bytes, params.privateKey).toString("base64url"),
  };
}

describe("Phase 2.2 key registration & Proof of Possession", () => {
  let state: ReturnType<typeof createInMemoryRepo>;

  beforeEach(() => {
    state = createInMemoryRepo({
      id: AGENT_ID,
      owner_id: OWNER_ID,
      status: "active",
      archived_at: null,
    });
  });

  it("registers a valid key, stores only challenge hash, and activates on valid PoP", async () => {
    const { publicKey, privateKey } = makePair();
    const reg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-1",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "edge-key-01",
          algorithm: "ed25519",
          public_key_pem: publicKey,
          expires_at: "2027-12-27T14:30:00Z",
        },
      },
      state.repo
    );

    expect(reg.ok).toBe(true);
    if (!reg.ok) return;
    expect(reg.data.status).toBe("pending");
    expect(reg.data.key_version).toBe(1);

    // Ensure raw challenge and private key are NOT persisted anywhere in challenges/audits
    expect(JSON.stringify([...state.challenges.values()])).not.toContain(
      reg.data.challenge
    );
    expect(JSON.stringify(state.audits)).not.toContain(privateKey);
    expect(JSON.stringify(state.audits)).not.toContain(reg.data.challenge);

    const pop = signPop({
      privateKey,
      agentId: AGENT_ID,
      keyId: reg.data.key_id,
      keyVersion: reg.data.key_version,
      challenge: reg.data.challenge,
    });

    const verified = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-2",
        nowMs: FIXED_NOW_MS,
        body: pop,
      },
      state.repo
    );

    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.data.status).toBe("active");
    }

    // Replaying the consumed challenge fails
    const replay = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-3",
        nowMs: FIXED_NOW_MS,
        body: pop,
      },
      state.repo
    );
    expect(replay.ok).toBe(false);
    if (!replay.ok) expect(replay.status).toBe(409);
  });

  it("does NOT consume challenge when signature is invalid, allowing valid retry", async () => {
    const pair = makePair();
    const attacker = makePair();
    const reg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-1",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "retry-key-01",
          algorithm: "ed25519",
          public_key_pem: pair.publicKey,
        },
      },
      state.repo
    );
    if (!reg.ok) throw new Error("expected registration ok");

    const badPop = signPop({
      privateKey: attacker.privateKey,
      agentId: AGENT_ID,
      keyId: reg.data.key_id,
      keyVersion: reg.data.key_version,
      challenge: reg.data.challenge,
    });

    const failed = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-bad",
        nowMs: FIXED_NOW_MS,
        body: badPop,
      },
      state.repo
    );

    expect(failed.ok).toBe(false);
    if (!failed.ok) expect(failed.code).toBe("INVALID_SIGNATURE");
    expect(state.securityEvents.some((e) => e.event_type === "key.pop_failed")).toBe(
      true
    );

    // Challenge must remain unconsumed and usable by rightful key holder
    const goodPop = signPop({
      privateKey: pair.privateKey,
      agentId: AGENT_ID,
      keyId: reg.data.key_id,
      keyVersion: reg.data.key_version,
      challenge: reg.data.challenge,
    });

    const succeeded = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-good",
        nowMs: FIXED_NOW_MS,
        body: goodPop,
      },
      state.repo
    );
    expect(succeeded.ok).toBe(true);
  });

  it("rejects expired challenge, wrong owner, private key PEM, revoked key, and inactive/archived agent", async () => {
    const pair = makePair();

    // Private key rejected
    const privAttempt = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-priv",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "priv-key-01",
          algorithm: "ed25519",
          public_key_pem: pair.privateKey,
        },
      },
      state.repo
    );
    expect(privAttempt.ok).toBe(false);
    if (!privAttempt.ok) expect(privAttempt.code).toBe("PRIVATE_KEY_REJECTED");
    expect(state.keys.size).toBe(0);

    // Wrong owner rejected
    const wrongOwner = await registerAgentKey(
      {
        actorUserId: OTHER_USER_ID,
        agentId: AGENT_ID,
        requestId: "req-other",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "other-key-01",
          algorithm: "ed25519",
          public_key_pem: pair.publicKey,
        },
      },
      state.repo
    );
    expect(wrongOwner.ok).toBe(false);
    if (!wrongOwner.ok) expect(wrongOwner.status).toBe(403);

    // Valid registration followed by expired challenge check
    const reg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-exp",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "exp-key-01",
          algorithm: "ed25519",
          public_key_pem: pair.publicKey,
        },
      },
      state.repo
    );
    if (!reg.ok) throw new Error("expected ok");

    const laterMs = FIXED_NOW_MS + 6 * 60 * 1000;
    const pop = signPop({
      privateKey: pair.privateKey,
      agentId: AGENT_ID,
      keyId: reg.data.key_id,
      keyVersion: reg.data.key_version,
      challenge: reg.data.challenge,
      timestamp: new Date(laterMs).toISOString().replace(/\.\d{3}Z$/, "Z"),
    });
    const expired = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-exp-v",
        nowMs: laterMs,
        body: pop,
      },
      state.repo
    );
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe("CHALLENGE_EXPIRED");

    // Revoked key cannot be verified
    const keyRow = [...state.keys.values()][0]!;
    keyRow.status = "revoked";
    const revokedAttempt = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-rev",
        nowMs: FIXED_NOW_MS,
        body: signPop({
          privateKey: pair.privateKey,
          agentId: AGENT_ID,
          keyId: reg.data.key_id,
          keyVersion: reg.data.key_version,
          challenge: reg.data.challenge,
        }),
      },
      state.repo
    );
    expect(revokedAttempt.ok).toBe(false);
    if (!revokedAttempt.ok) expect(revokedAttempt.code).toBe("KEY_NOT_PENDING");

    // Archived agent cannot register keys
    state.agents.get(AGENT_ID)!.archived_at = FIXED_NOW_ISO;
    const archivedReg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-arch",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "arch-key-01",
          algorithm: "ed25519",
          public_key_pem: makePair().publicKey,
        },
      },
      state.repo
    );
    expect(archivedReg.ok).toBe(false);
    if (!archivedReg.ok) expect(archivedReg.code).toBe("AGENT_INACTIVE");
  });

  it("enforces bounded JSON body parsing, rate limiting, and unauthenticated route rejection", async () => {
    // Oversized body rejected with 413
    const oversized = new Request("http://localhost/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ pad: "x".repeat(20_000) }),
    });
    const tooLarge = await readBoundedJsonBody(oversized, 16 * 1024);
    expect(tooLarge.ok).toBe(false);
    if (!tooLarge.ok) expect(tooLarge.status).toBe(413);

    // Malformed JSON rejected with 400
    const badJson = new Request("http://localhost/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not-json",
    });
    const parsedBad = await readBoundedJsonBody(badJson, 16 * 1024);
    expect(parsedBad.ok).toBe(false);
    if (!parsedBad.ok) expect(parsedBad.status).toBe(400);

    // Rate limiter throttles excess attempts
    const limiter = new SlidingWindowRateLimiter();
    expect(limiter.check("u1", 2, 60_000, FIXED_NOW_MS).allowed).toBe(true);
    expect(limiter.check("u1", 2, 60_000, FIXED_NOW_MS + 10).allowed).toBe(true);
    const blocked = limiter.check("u1", 2, 60_000, FIXED_NOW_MS + 20);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

    // API routes reject unauthenticated callers with 401
    const regReq = new NextRequest(`http://localhost/api/agents/${AGENT_ID}/keys`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    const regRes = await registerRoute(regReq, {
      params: Promise.resolve({ agentId: AGENT_ID }),
    });
    expect(regRes.status).toBe(401);

    const verReq = new NextRequest(
      `http://localhost/api/agents/${AGENT_ID}/keys/edge-key-01/verify`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      }
    );
    const verRes = await verifyRoute(verReq, {
      params: Promise.resolve({ agentId: AGENT_ID, keyId: "edge-key-01" }),
    });
    expect(verRes.status).toBe(401);
  });

  it("P22-02: enforces global per-user rate limit across rotated agentId and keyId values and isolates resource churn", () => {
    const regLimiters = {
      global: new SlidingWindowRateLimiter(10, { evictOldestWhenFull: false }),
      resource: new SlidingWindowRateLimiter(3, { evictOldestWhenFull: true }),
    };
    for (let i = 0; i < KEY_REG_USER_GLOBAL_LIMIT; i++) {
      const decision = checkKeyEndpointRateLimit(
        {
          kind: "register",
          userId: OWNER_ID,
          resourceId: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
          nowMs: FIXED_NOW_MS + i,
        },
        regLimiters
      );
      expect(decision.allowed).toBe(true);
    }
    // Resource limiter stayed bounded via eviction while global limiter still blocked OWNER_ID
    expect(regLimiters.resource.size).toBe(3);
    expect(regLimiters.global.size).toBe(1);
    const regBlocked = checkKeyEndpointRateLimit(
      {
        kind: "register",
        userId: OWNER_ID,
        resourceId: "00000000-0000-4000-8000-999999999999",
        nowMs: FIXED_NOW_MS + 100,
      },
      regLimiters
    );
    expect(regBlocked.allowed).toBe(false);
    expect(regBlocked.retryAfterSeconds).toBeGreaterThan(0);

    // Independent user is unaffected even though resource limiter was saturated
    expect(
      checkKeyEndpointRateLimit(
        {
          kind: "register",
          userId: OTHER_USER_ID,
          resourceId: AGENT_ID,
          nowMs: FIXED_NOW_MS + 100,
        },
        regLimiters
      ).allowed
    ).toBe(true);

    // Verify endpoint global limit cannot be bypassed by rotating keyId
    const popLimiters = {
      global: new SlidingWindowRateLimiter(10, { evictOldestWhenFull: false }),
      resource: new SlidingWindowRateLimiter(5, { evictOldestWhenFull: true }),
    };
    for (let i = 0; i < KEY_POP_USER_GLOBAL_LIMIT; i++) {
      expect(
        checkKeyEndpointRateLimit(
          {
            kind: "verify",
            userId: OWNER_ID,
            resourceId: `rotated-key-${i}`,
            nowMs: FIXED_NOW_MS + i,
          },
          popLimiters
        ).allowed
      ).toBe(true);
    }
    expect(
      checkKeyEndpointRateLimit(
        {
          kind: "verify",
          userId: OWNER_ID,
          resourceId: "rotated-key-brand-new",
          nowMs: FIXED_NOW_MS + 200,
        },
        popLimiters
      ).allowed
    ).toBe(false);

    // Global limiter fails closed if genuinely exhausted; expired entries prune safely
    const boundedGlobal = new SlidingWindowRateLimiter(2, {
      evictOldestWhenFull: false,
    });
    expect(boundedGlobal.check("g1", 5, 1_000, FIXED_NOW_MS).allowed).toBe(true);
    expect(boundedGlobal.check("g2", 5, 1_000, FIXED_NOW_MS).allowed).toBe(true);
    expect(boundedGlobal.check("g3", 5, 1_000, FIXED_NOW_MS).allowed).toBe(false);
    expect(boundedGlobal.size).toBe(2);
    expect(boundedGlobal.check("g3", 5, 1_000, FIXED_NOW_MS + 2_000).allowed).toBe(true);
    expect(boundedGlobal.size).toBe(1);
  });

  it("P22-03: rejects impossible calendar dates with 400 INVALID_REQUEST", async () => {
    const { publicKey } = makePair();

    const impossibleExpiry = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-bad-date-1",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "date-key-01",
          algorithm: "ed25519",
          public_key_pem: publicKey,
          expires_at: "2027-02-31T00:00:00Z",
        },
      },
      state.repo
    );
    expect(impossibleExpiry.ok).toBe(false);
    if (!impossibleExpiry.ok) {
      expect(impossibleExpiry.status).toBe(400);
      expect(impossibleExpiry.code).toBe("INVALID_REQUEST");
    }

    const reg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-date-ok",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "date-key-02",
          algorithm: "ed25519",
          public_key_pem: publicKey,
        },
      },
      state.repo
    );
    if (!reg.ok) throw new Error("expected registration ok");

    const impossiblePopTimestamp = await verifyAgentKeyPossession(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        requestId: "req-bad-date-2",
        nowMs: FIXED_NOW_MS,
        body: {
          challenge: reg.data.challenge,
          nonce: generateNonce(24),
          timestamp: "2026-04-31T12:00:00Z",
          signature: "A".repeat(86),
        },
      },
      state.repo
    );
    expect(impossiblePopTimestamp.ok).toBe(false);
    if (!impossiblePopTimestamp.ok) {
      expect(impossiblePopTimestamp.status).toBe(400);
      expect(impossiblePopTimestamp.code).toBe("INVALID_REQUEST");
    }
    expect(state.securityEvents.length).toBe(0);
  });

  it("P22-05: validates x-request-id strictly and substitutes a UUID for invalid headers", () => {
    const uuidRe =
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

    expect(resolveSafeRequestId("req_01.ab:cd-ef")).toBe("req_01.ab:cd-ef");
    expect(resolveSafeRequestId("a".repeat(64))).toBe("a".repeat(64));

    const invalidInputs = [
      null,
      "",
      "a".repeat(65),
      "req with spaces",
      "req\r\ninjected",
      "req<script>",
      "req/path",
    ];

    for (const raw of invalidInputs) {
      const resolved = resolveSafeRequestId(raw);
      expect(resolved).toMatch(uuidRe);
      expect(resolved).not.toBe(raw);
    }
  });

  it("P22-04: handles evidence persistence failures safely with sanitized structured logs", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const pair = makePair();
      const attacker = makePair();
      const reg = await registerAgentKey(
        {
          actorUserId: OWNER_ID,
          agentId: AGENT_ID,
          requestId: "req-audit-ok",
          nowMs: FIXED_NOW_MS,
          body: {
            key_id: "audit-fail-key",
            algorithm: "ed25519",
            public_key_pem: pair.publicKey,
          },
        },
        state.repo
      );
      if (!reg.ok) throw new Error("expected registration ok");

      // Only one key.registered audit event should exist (written atomically by repo)
      expect(state.audits.filter((a) => a.action === "key.registered").length).toBe(1);

      const badPop = signPop({
        privateKey: attacker.privateKey,
        agentId: AGENT_ID,
        keyId: reg.data.key_id,
        keyVersion: reg.data.key_version,
        challenge: reg.data.challenge,
      });

      const failingRepo: KeyServiceRepository = {
        ...state.repo,
        async recordSecurityEvent() {
          throw new Error(`secret-leak:${reg.data.challenge}:${badPop.signature}`);
        },
        async recordAuditEvent() {
          throw new Error(`secret-leak:${pair.privateKey}`);
        },
      };

      const res = await verifyAgentKeyPossession(
        {
          actorUserId: OWNER_ID,
          agentId: AGENT_ID,
          keyId: reg.data.key_id,
          requestId: "req-audit-fail",
          nowMs: FIXED_NOW_MS,
          body: badPop,
        },
        failingRepo
      );

      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("INVALID_SIGNATURE");

      expect(errorSpy).toHaveBeenCalledTimes(2);
      const loggedOutput = errorSpy.mock.calls.map((c) => String(c[0])).join("\n");
      expect(loggedOutput).toContain("evidence_persistence_failed");
      expect(loggedOutput).toContain("security_events");
      expect(loggedOutput).toContain("audit_events");
      expect(loggedOutput).not.toContain(reg.data.challenge);
      expect(loggedOutput).not.toContain(badPop.signature);
      expect(loggedOutput).not.toContain(pair.publicKey);
      expect(loggedOutput).not.toContain(pair.privateKey);
      expect(loggedOutput).not.toContain("secret-leak");

      // Direct helper sanitizes unexpected error codes AND unsafe request IDs (F-221-02)
      logEvidencePersistenceFailure({
        table: "audit_events",
        action: "key.verify_failed",
        outcome: "denied",
        requestId: "bad\nreq id with spaces",
        errorCode: "invalid\nerror value",
      });
      const lastLog = JSON.parse(String(errorSpy.mock.calls[2]?.[0])) as Record<
        string,
        string | null
      >;
      expect(lastLog.error_code).toBe("UNKNOWN");
      expect(lastLog.request_id).toBeNull();

      // Returned PostgREST { error } branch inside createSupabaseKeyRepository (F-221-04)
      const mockAdmin = {
        from: () => ({
          insert: async () => ({
            error: { code: "42501", message: `raw-secret:${pair.privateKey}` },
          }),
        }),
      } as unknown as Parameters<typeof createSupabaseKeyRepository>[0];
      const supaRepo = createSupabaseKeyRepository(mockAdmin);
      await supaRepo.recordAuditEvent({
        actor_profile_id: OWNER_ID,
        actor_agent_id: AGENT_ID,
        action: "key.verify_failed",
        resource_type: "agent_keys",
        resource_id: null,
        outcome: "denied",
        request_id: "req-pg-err",
        metadata: {},
      });
      await supaRepo.recordSecurityEvent({
        agent_id: AGENT_ID,
        profile_id: OWNER_ID,
        event_type: "key.pop_failed",
        severity: "medium",
        summary: "failed",
        details: {},
      });
      expect(errorSpy).toHaveBeenCalledTimes(5);
      const pgAuditLog = JSON.parse(String(errorSpy.mock.calls[3]?.[0])) as Record<
        string,
        string | null
      >;
      expect(pgAuditLog.table).toBe("audit_events");
      expect(pgAuditLog.error_code).toBe("42501");
      expect(pgAuditLog.request_id).toBe("req-pg-err");
      expect(errorSpy.mock.calls.map((c) => String(c[0])).join("\n")).not.toContain(
        "raw-secret"
      );
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("F-221-05 & F-221-03: maps only explicit agent_keys unique constraints and caps challenge expiry to key expiry", async () => {
    expect(
      mapRegistrationRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "agent_keys_key_id_key"',
      })
    ).toEqual({ ok: false, code: "CONFLICT" });

    expect(
      mapRegistrationRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "agent_keys_key_fingerprint_key"',
      })
    ).toEqual({ ok: false, code: "CONFLICT" });

    expect(
      mapRegistrationRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "key_challenges_challenge_hash_key"',
      })
    ).toEqual({ ok: false, code: "INTERNAL_ERROR" });

    expect(
      mapRegistrationRpcError({
        code: "23505",
        message: 'duplicate key value violates unique constraint "some_other_unique_constraint"',
      })
    ).toEqual({ ok: false, code: "INTERNAL_ERROR" });

    // Short-lived key (2 minutes out) caps challenge_expires_at <= expires_at
    const shortExpiry = "2026-12-27T14:32:00Z";
    const reg = await registerAgentKey(
      {
        actorUserId: OWNER_ID,
        agentId: AGENT_ID,
        requestId: "req-short-exp",
        nowMs: FIXED_NOW_MS,
        body: {
          key_id: "short-exp-key",
          algorithm: "ed25519",
          public_key_pem: makePair().publicKey,
          expires_at: shortExpiry,
        },
      },
      state.repo
    );
    expect(reg.ok).toBe(true);
    if (reg.ok) {
      expect(Date.parse(reg.data.challenge_expires_at)).toBeLessThanOrEqual(
        Date.parse(shortExpiry)
      );
    }
  });
});
