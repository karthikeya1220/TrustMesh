import { describe, expect, it } from "vitest";
import {
  formatKeyFingerprint,
  redactSensitiveText,
} from "@/lib/crypto/redaction";

describe("crypto redaction helpers", () => {
  it("formats valid SHA-256 hex fingerprints", () => {
    const hex =
      "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff";
    expect(formatKeyFingerprint(hex)).toBe("a1b2c3d4:e5f60718:ccddeeff");
  });

  it("rejects malformed fingerprints", () => {
    expect(() => formatKeyFingerprint("not-hex")).toThrow(/Invalid SHA-256/);
  });

  it("redacts OpenRouter keys, JWTs, Supabase secret keys, and bearer tokens", () => {
    const sample =
      "sk-or-v1-1234567890abcdef eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature sb_secret_abcdefghij Bearer token123";
    const redacted = redactSensitiveText(sample);
    expect(redacted).not.toContain("sk-or-v1-");
    expect(redacted).not.toContain("eyJhbGciOiJIUzI1NiJ9");
    expect(redacted).not.toContain("sb_secret_");
    expect(redacted).not.toContain("token123");
  });
});
