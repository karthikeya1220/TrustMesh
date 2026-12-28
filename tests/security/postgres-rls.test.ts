import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const SCRIPT_PATH = resolve(__dirname, "../../scripts/test-rls.sh");
const EXPECTED_MIN_PASS_ASSERTIONS = 141;
const EXPECTED_CONC_PASS_ASSERTIONS = 8;

describe("PostgreSQL 16 live RLS, trigger & concurrency security suite", () => {
  it("applies all forward-only migrations and passes every single-session and two-connection assertion", () => {
    const result = spawnSync("bash", [SCRIPT_PATH], {
      encoding: "utf8",
      timeout: 30000,
    });

    const stdout = result.stdout ?? "";
    const stderr = result.stderr ?? "";
    const combined = `${stdout}\n${stderr}`;

    expect(
      result.status,
      `scripts/test-rls.sh failed (exit ${String(result.status)}):\n${combined}`
    ).toBe(0);

    expect(combined).not.toMatch(/\bFAIL:/);
    expect(combined).not.toMatch(/\bCONC_FAIL:/);
    expect(combined).not.toMatch(/\bERROR:/);

    const passLines = stderr
      .split("\n")
      .filter((line) => line.includes("NOTICE:  PASS:"));

    expect(
      passLines.length,
      `Expected at least ${EXPECTED_MIN_PASS_ASSERTIONS} PASS assertions in stderr, got ${passLines.length}:\n${stderr}`
    ).toBeGreaterThanOrEqual(EXPECTED_MIN_PASS_ASSERTIONS);

    const concPassLines = stdout
      .split("\n")
      .filter((line) => line.startsWith("CONC_PASS:"));

    expect(
      concPassLines.length,
      `Expected ${EXPECTED_CONC_PASS_ASSERTIONS} CONC_PASS assertions in stdout, got ${concPassLines.length}:\n${stdout}`
    ).toBe(EXPECTED_CONC_PASS_ASSERTIONS);

    const requiredAssertionFragments = [
      "NEW-01: modern request.jwt.claims role=authenticated detected",
      "NEW-01: guard blocks SECURITY DEFINER RPC under modern request.jwt.claims",
      "NEW-01: malformed JSON claims fail closed",
      "NEW-01: missing role in JSON claims fails closed",
      "NEW-01: legacy request.jwt.claim.role=authenticated detected",
      "NEW-01: modern service_role remains trusted server context",
      "NEW-01: conflicting JWT role claims fail closed",
      "NEW-02A: assignment to cancelled task rejected",
      "NEW-02A: assignment to verified task rejected",
      "NEW-02A: assignment to archived task rejected",
      "NEW-02B: receipt on proposed assignment rejected",
      "NEW-02B: duplicate pending receipt rejected by partial unique index",
      "NEW-02C: review on unapproved receipt rejected",
      "NEW-02C: self-review rejected even with approved receipt",
      "NEW-02C: legitimate review of approved receipt accepted",
      "NEW-02C: duplicate reviewer/receipt review rejected",
      "NEW-02C: review on declined assignment rejected",
      "NEW-02D: owner cannot reactivate revoked agent",
      "NEW-02D: owner cannot unarchive archived agent",
      "NEW-03: unassigned existing private recipient rejected by RLS",
      "NEW-03: nonexistent recipient returns identical RLS error (no FK oracle)",
      "NEW-03: hard DELETE on agent_permissions revoked",
      "NEW-03: hard DELETE on agent_capabilities revoked",
      "NEW-03: revoked permission cannot be reactivated",
      "NEW-03: archived capability cannot be unarchived",
      "V-01: service_role has USAGE on private schema",
      "V-01: service_role has EXECUTE on private.is_client_request()",
      "V-01: anon denied USAGE on private schema",
      "V-01: anon denied EXECUTE on private.is_client_request()",
      "V-01: no blanket EXECUTE granted to service_role on guard triggers",
      "V-01: service_role updated profiles.role through guard trigger",
      "V-01: service_role updated agents.trust_score through guard trigger",
      "V-01: anon denied UPDATE on public.profiles",
      "V-01: anon denied UPDATE on public.agents",
      "V-02: guard_task_assignment_insert is SECURITY DEFINER with empty search_path",
      "V-02: direct EXECUTE on guard_task_assignment_insert revoked from public, anon, authenticated",
      "V-03: agent_permissions.revoked_at INSERT revoked",
      "V-03: agent_permissions.revoked_by INSERT revoked",
      "V-03: agent_capabilities.archived_at INSERT revoked",
      "V-03: agent_capabilities.archived_by INSERT revoked",
      "V-03: agent_permissions INSERT with forged revoked_at/revoked_by rejected",
      "V-03: agent_capabilities INSERT with forged archived_at/archived_by rejected",
      "V-03: legitimate agent_permissions INSERT succeeds with NULL lifecycle fields",
      "V-03: legitimate agent_capabilities INSERT succeeds with NULL lifecycle fields",
      "V-03: server insert rejects mismatched revoked_at/revoked_by pair",
      "P2.1: agent_key_counters inaccessible to anon and authenticated",
      "P2.1: private-key PEM rejected in agent_keys",
      "P2.1: first key gets version 1 and forced pending status",
      "P2.1: second key atomically allocated version 2",
      "P2.1: agent_keys public_key_pem is immutable",
      "P2.1: revoked key cannot be reactivated",
      "P2.1: historical agent_keys deletion blocked",
      "P2.1: signature metadata INSERT revoked from authenticated on messages and receipts",
      "P2.1: historical message stays linked to original revoked public key",
      "P2.1: unsigned human message remains compatible",
      "P2.1: client forgery of verification_status blocked",
      "P2.1: mismatched key_id/sender_agent_id rejected by composite FK",
      "F-03: revocation_reason forced NULL on INSERT",
      "F-04: active key expires_at extension blocked",
      "F-04: active key expires_at shortening allowed",
      "F-06: verified receipt signature metadata is immutable",
      "P2.2: key_challenges and activate RPC restricted strictly to service_role",
      "P2.2: atomic PoP activation succeeds for valid owner/challenge",
      "P2.2: replayed PoP challenge rejected",
      "P2.2: key_challenges deletion blocked",
      "P22-01: register_agent_key_with_challenge restricted strictly to service_role",
      "P22-01: client JWT context blocked inside register RPC",
      "P22-01: atomic registration creates pending key version 1",
      "P22-04: atomic registration persisted challenge, counter=2, and key.registered audit event",
      "P22-01: wrong owner rejected by register RPC",
      "P22-01: invalid request_id rejected by register RPC",
      "P22-01: duplicate challenge_hash triggers unique_violation",
      "P22-01: failed challenge insert rolled back key, challenge, counter, and audit event atomically",
      "P22-01: past challenge_expires_at rejected by register RPC",
      "P22-01: archived agent rejected by register RPC",
      "F-221-03: both RPCs retain strict service_role-only EXECUTE grants",
      "F-221-03: non-ed25519 algorithm rejected by register RPC",
      "F-221-03: challenge expiry exceeding key expiry rejected",
      "F-221-03: invalid request_id rejected by activate RPC",
      "F-221-04: all failed RPC validations left agent_keys, key_challenges, counters, and audit_events unchanged",
      "P2.3: agent_message_nonces and submit_signed_agent_message restricted strictly to service_role",
      "P2.3: client JWT context blocked inside submit_signed_agent_message",
      "P2.3: valid signed message persisted atomically with nonce and message.accepted audit",
      "P2.3: cross-task replayed nonce triggers unique_violation",
      "P2.3: replayed nonce rolled back agent_messages and audit_events atomically",
      "P2.3: agent_message_nonces UPDATE blocked",
      "P2.3: agent_message_nonces DELETE blocked",
      "P2.3: system message_type rejected by submit_signed_agent_message",
      "P2.3: unassigned recipient rejected by submit_signed_agent_message",
      "P2.3: cancelled task rejected by submit_signed_agent_message",
      "P2.3: revoked key rejected by submit_signed_agent_message",
      "P2.4: assign_orchestration_agents restricted strictly to service_role",
      "P2.4: client JWT context blocked inside assign_orchestration_agents",
      "P2.4: duplicate agent across roles rejected",
      "P2.4: atomic role assignment creates scout/analyst/auditor and sets task assigned",
      "P2.4: clients denied direct UPDATE on tasks.result",
      "P2.5: award_verified_reputation restricted strictly to service_role",
      "P2.5: client JWT context blocked inside award_verified_reputation",
      "P2.5: self-verification by agent owner rejected",
      "P2.5: unapproved pending receipt rejected for positive reputation",
      "P2.5: verified receipt awards Bayesian score (58.33) and updates agents.trust_score",
      "P2.5: duplicate reputation award blocked by idempotent unique index",
      "COMP-02: unrelated non-owner rejected with REVIEWER_NOT_TASK_OWNER",
      "COMP-03: rejected receipt applies Bayesian penalty (41.67)",
      "COMP-04: declined assignment rejected with AGENT_NOT_ASSIGNED_TO_TASK",
    ];

    for (const fragment of requiredAssertionFragments) {
      expect(stderr, `Missing assertion: ${fragment}`).toContain(fragment);
    }

    for (const fragment of [
      "V-02: task cancel vs concurrent assignment INSERT blocked (count=0)",
      "V-02: agent revoke/archive vs concurrent assignment INSERT blocked (count=0)",
      "V-02: agent revoke vs concurrent assignment activation blocked (status=accepted)",
      "V-02: ordinary valid assignment creation succeeds",
      "F-05: concurrent agent_keys version allocation produced 1,2 (next_version=3)",
      "P2.2: concurrent PoP attempts serialized (exactly 1 succeeded, audit_count=1)",
      "P22-01: concurrent atomic registration RPC produced 1,2 (next_version=3, challenges=2, audits=2)",
      "P2.3: concurrent duplicate nonce serialized (exactly 1 succeeded, msg=1, nonce=1, audit=1)",
    ]) {
      expect(stdout, `Missing concurrency assertion: ${fragment}`).toContain(fragment);
    }
  }, 30000);
});
