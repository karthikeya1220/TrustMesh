import { describe, expect, it } from "vitest";
import { isProtectedRoute } from "@/config/navigation";
import {
  resolveSafeAppOrigin,
  sanitizeRedirectPath,
} from "@/features/auth/utils";
import { extractPrincipalFromClaims } from "@/lib/supabase/auth";

describe("authentication helpers", () => {
  it("accepts safe same-origin relative redirect paths", () => {
    expect(sanitizeRedirectPath("/dashboard")).toBe("/dashboard");
    expect(sanitizeRedirectPath("/agents?tab=keys")).toBe("/agents?tab=keys");
  });

  it("blocks open-redirect, control-char, tab, null-byte, backslash, and encoded payloads", () => {
    const payloads = [
      "//evil.example/phish",
      "https://evil.example",
      "http://evil.example/login",
      "javascript:alert(1)",
      "/\\evil.example",
      "/evil\\..\\path",
      "/ok\r\nSet-Cookie: evil=1",
      "/\t/evil.example",
      "/\0/evil.example",
      "/%2f%2fevil.example",
      "/%2F/evil.example",
      "/%5cevil.example",
      "/%252f%252fevil.example",
      "/%09/evil.example",
      "/%00/evil.example",
      "///evil.example",
      "dashboard",
      "",
      undefined,
      null,
    ];

    for (const payload of payloads) {
      expect(
        sanitizeRedirectPath(payload, "/dashboard"),
        `expected fallback for ${JSON.stringify(payload)}`
      ).toBe("/dashboard");
    }
  });

  it("resolves canonical app origin safely", () => {
    expect(
      resolveSafeAppOrigin("https://app.trustmesh.dev", "https://spoofed.evil")
    ).toBe("https://app.trustmesh.dev");
    expect(
      resolveSafeAppOrigin("not-a-url", "http://localhost:3000")
    ).toBe("http://localhost:3000");
  });

  it("extracts principal only from valid, non-expired JWT claims", () => {
    const now = 1_700_000_000;
    expect(
      extractPrincipalFromClaims(
        {
          sub: "8f35c86d-b65d-401d-b0a4-f72af0d5d4e2",
          email: "operator@trustmesh.dev",
          session_id: "sess-1",
          exp: now + 300,
        },
        now
      )
    ).toEqual({
      userId: "8f35c86d-b65d-401d-b0a4-f72af0d5d4e2",
      email: "operator@trustmesh.dev",
      sessionId: "sess-1",
    });

    expect(extractPrincipalFromClaims({ sub: "", exp: now + 300 }, now)).toBeNull();
    expect(
      extractPrincipalFromClaims(
        { sub: "8f35c86d-b65d-401d-b0a4-f72af0d5d4e2", exp: now - 1 },
        now
      )
    ).toBeNull();
    expect(extractPrincipalFromClaims(null, now)).toBeNull();
  });

  it("identifies protected dashboard routes accurately", () => {
    expect(isProtectedRoute("/dashboard")).toBe(true);
    expect(isProtectedRoute("/agents/123")).toBe(true);
    expect(isProtectedRoute("/tasks")).toBe(true);
    expect(isProtectedRoute("/trust")).toBe(true);
    expect(isProtectedRoute("/security")).toBe(true);
    expect(isProtectedRoute("/audit")).toBe(true);

    expect(isProtectedRoute("/")).toBe(false);
    expect(isProtectedRoute("/login")).toBe(false);
    expect(isProtectedRoute("/register")).toBe(false);
    expect(isProtectedRoute("/dashboard-public")).toBe(false);
  });
});
