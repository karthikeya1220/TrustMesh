import { describe, expect, it } from "vitest";
import {
  isOpenRouterConfigured,
  isSupabaseConfigured,
  parseOpenRouterEnv,
  parsePublicSupabaseEnv,
  parseServiceRoleKey,
} from "@/config/env";

describe("configuration validation", () => {
  it("parses valid public Supabase configuration", () => {
    const env = parsePublicSupabaseEnv({
      NEXT_PUBLIC_APP_URL: "https://trustmesh.example",
      NEXT_PUBLIC_SUPABASE_URL: "https://abc123.supabase.co",
      NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_demo_key",
    });

    expect(env).toEqual({
      appUrl: "https://trustmesh.example",
      url: "https://abc123.supabase.co",
      key: "sb_publishable_demo_key",
    });
  });

  it("supports legacy anon key fallback when publishable key is unset", () => {
    const env = parsePublicSupabaseEnv({
      NEXT_PUBLIC_SUPABASE_URL: "http://127.0.0.1:54321",
      NEXT_PUBLIC_SUPABASE_ANON_KEY: "legacy-anon-key",
    });

    expect(env.key).toBe("legacy-anon-key");
    expect(env.appUrl).toBe("http://localhost:3000");
  });

  it("rejects secret keys placed in NEXT_PUBLIC_ variables", () => {
    expect(() =>
      parsePublicSupabaseEnv({
        NEXT_PUBLIC_SUPABASE_URL: "https://abc123.supabase.co",
        NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: "sb_secret_should_fail",
      })
    ).toThrow(/Secret keys must never/);
  });

  it("rejects legacy JWT service_role credentials placed in NEXT_PUBLIC_ variables", () => {
    const encode = (obj: object) =>
      Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
    const syntheticServiceRoleJwt = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
      role: "service_role",
      iss: "supabase-test",
    })}.synthetic_sig`;

    expect(() =>
      parsePublicSupabaseEnv({
        NEXT_PUBLIC_SUPABASE_URL: "https://abc123.supabase.co",
        NEXT_PUBLIC_SUPABASE_ANON_KEY: syntheticServiceRoleJwt,
      })
    ).toThrow(/service_role JWT/);
  });

  it("allows legacy anon JWT credentials in NEXT_PUBLIC_ variables", () => {
    const encode = (obj: object) =>
      Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
    const syntheticAnonJwt = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({
      role: "anon",
      iss: "supabase-test",
    })}.synthetic_sig`;

    const env = parsePublicSupabaseEnv({
      NEXT_PUBLIC_SUPABASE_URL: "https://abc123.supabase.co",
      NEXT_PUBLIC_SUPABASE_ANON_KEY: syntheticAnonJwt,
    });
    expect(env.key).toBe(syntheticAnonJwt);
  });

  it("rejects non-HTTPS remote Supabase URLs", () => {
    expect(() =>
      parsePublicSupabaseEnv({
        NEXT_PUBLIC_SUPABASE_URL: "http://remote.supabase.co",
        NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: "sb_publishable_demo_key",
      })
    ).toThrow(/HTTPS/);
  });

  it("fails closed when Supabase variables are absent", () => {
    expect(isSupabaseConfigured({})).toBe(false);
    expect(() => parseServiceRoleKey({})).toThrow(/SUPABASE_SERVICE_ROLE_KEY/);
  });

  it("validates OpenRouter config and trims trailing slashes", () => {
    const env = parseOpenRouterEnv({
      OPENROUTER_API_KEY: "sk-or-v1-test-key",
      OPENROUTER_BASE_URL: "https://openrouter.ai/api/v1///",
      OPENROUTER_TIMEOUT_MS: "8000",
    });

    expect(env.baseUrl).toBe("https://openrouter.ai/api/v1");
    expect(env.timeoutMs).toBe(8000);
    expect(env.defaultModel).toBe("anthropic/claude-3.5-sonnet");
  });

  it("rejects insecure HTTP OpenRouter URLs and out-of-range timeouts", () => {
    expect(
      isOpenRouterConfigured({
        OPENROUTER_API_KEY: "sk-or-v1-test",
        OPENROUTER_BASE_URL: "http://openrouter.ai/api/v1",
      })
    ).toBe(false);

    expect(() =>
      parseOpenRouterEnv({
        OPENROUTER_API_KEY: "sk-or-v1-test",
        OPENROUTER_TIMEOUT_MS: "50",
      })
    ).toThrow();
  });
});
