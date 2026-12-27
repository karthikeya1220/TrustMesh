import { describe, expect, it } from "vitest";
import {
  CANONICAL_DOMAIN_PREFIX,
  serializeCanonicalEnvelope,
  serializeReceiptPayload,
  type CanonicalEnvelope,
} from "@/lib/crypto/canonical";
import { generateNonce, sha256Hex } from "@/lib/crypto/ed25519";

const BASE: CanonicalEnvelope = {
  version: "tm-ed25519-v1",
  action: "message.submit",
  agent_id: "11111111-1111-4111-8111-111111111111",
  key_id: "agent-key-01",
  key_version: 3,
  task_id: "22222222-2222-4222-8222-222222222222",
  message_type: "text",
  nonce: generateNonce(24),
  timestamp: "2026-12-27T14:30:00Z",
  payload_hash: sha256Hex("payload"),
};

describe("canonical envelope serialization", () => {
  it("produces deterministic domain-separated length-prefixed UTF-8 bytes", () => {
    const a = serializeCanonicalEnvelope(BASE);
    const b = serializeCanonicalEnvelope({ ...BASE });
    expect(a.equals(b)).toBe(true);
    expect(a.toString("utf8").startsWith(`${CANONICAL_DOMAIN_PREFIX}\n`)).toBe(
      true
    );
    expect(a.toString("utf8")).toContain("12:agent-key-01");
    expect(a.toString("utf8")).toContain("1:3");
  });

  it("measures UTF-8 byte lengths (not JS UTF-16 code units) for multibyte & delimiter inputs", () => {
    const hash = sha256Hex("artifact");
    const unicodeSummary = "café:line1\n🚀";
    const expectedUtf8Bytes = Buffer.byteLength(unicodeSummary, "utf8");
    const jsCharLength = unicodeSummary.length;
    expect(expectedUtf8Bytes).toBeGreaterThan(jsCharLength);

    const frame = serializeReceiptPayload(hash, unicodeSummary).toString("utf8");
    expect(frame).toBe(`${hash}\n${expectedUtf8Bytes}:${unicodeSummary}`);

    // F-02: reject oversized summary (> 2000 chars)
    expect(() => serializeReceiptPayload(hash, "x".repeat(2001))).toThrow(
      /maximum allowed length/
    );
  });

  it("rejects delimiter injection via distinct length-prefixed key_id / fields", () => {
    const one = serializeCanonicalEnvelope({ ...BASE, key_id: "key:01" });
    const two = serializeCanonicalEnvelope({ ...BASE, key_id: "key:010" });
    expect(one.equals(two)).toBe(false);
  });

  it("enforces strict action/task_id/message_type coupling", () => {
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        action: "pop.challenge",
        task_id: "22222222-2222-4222-8222-222222222222",
        message_type: "pop",
      })
    ).toThrow(/pop\.challenge/);

    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        action: "receipt.submit",
        message_type: "text",
      })
    ).toThrow(/receipt\.submit/);

    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        action: "message.submit",
        message_type: "receipt",
      })
    ).toThrow(/message\.submit/);
  });

  it("rejects malformed UUIDs, timestamps, nonces, and payload hashes", () => {
    // Uppercase UUID
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        agent_id: "11111111-1111-4111-8111-11111111111A",
      })
    ).toThrow();

    // Non-UTC / fractional / invalid calendar timestamps
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        timestamp: "2026-12-27T14:30:00+05:30",
      })
    ).toThrow();
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        timestamp: "2026-12-27T14:30:00.123Z",
      })
    ).toThrow();
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        timestamp: "2026-02-31T14:30:00Z",
      })
    ).toThrow();

    // Short / padded / non-canonical nonce
    expect(() =>
      serializeCanonicalEnvelope({ ...BASE, nonce: "too_short" })
    ).toThrow();
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        nonce: "AAAAAAAAAAAAAAAAAAAAAA==",
      })
    ).toThrow();

    // Uppercase / short hash
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        payload_hash: BASE.payload_hash.toUpperCase(),
      })
    ).toThrow();
    expect(() =>
      serializeCanonicalEnvelope({ ...BASE, payload_hash: "deadbeef" })
    ).toThrow();

    // Reject extra unexpected properties (.strict())
    expect(() =>
      serializeCanonicalEnvelope({
        ...BASE,
        extra: "nope",
      } as CanonicalEnvelope)
    ).toThrow();
  });
});
