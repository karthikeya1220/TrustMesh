import { describe, expect, it, vi } from "vitest";
import {
  checkOpenRouterConnectivity,
  createChatCompletion,
} from "@/lib/openrouter/client";
import { resolveModelId } from "@/lib/openrouter/models";

const TEST_ENV = {
  apiKey: "sk-or-v1-fake-unit-test-key-000000",
  baseUrl: "https://openrouter.ai/api/v1",
  defaultModel: "openrouter/free",
  timeoutMs: 2000,
  appTitle: "TRUSTMESH",
};

describe("OpenRouter foundation", () => {
  it("validates free-tier model allowlist and rejects paid/disallowed models", () => {
    expect(resolveModelId("openrouter/free", "openrouter/free", { enforceAllowlist: true })).toEqual({
      ok: true,
      model: "openrouter/free",
    });
    expect(resolveModelId("google/gemma-4-26b-a4b-it:free", "openrouter/free", { enforceAllowlist: true })).toEqual({
      ok: true,
      model: "google/gemma-4-26b-a4b-it:free",
    });

    expect(resolveModelId("openai/gpt-4o-mini", "openrouter/free", { enforceAllowlist: true }).ok).toBe(false);
    expect(resolveModelId("unknown/model", "openrouter/free", { enforceAllowlist: true }).ok).toBe(false);
    expect(resolveModelId("not-a-model-id", "openrouter/free").ok).toBe(false);
  });

  it("returns NOT_CONFIGURED cleanly when API key is missing", async () => {
    const prev = process.env.OPENROUTER_API_KEY;
    delete process.env.OPENROUTER_API_KEY;
    try {
      const result = await checkOpenRouterConnectivity();
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("NOT_CONFIGURED");
      }
    } finally {
      if (prev !== undefined) process.env.OPENROUTER_API_KEY = prev;
    }
  });

  it("blocks disallowed models before issuing network calls", async () => {
    const fetchSpy = vi.fn();
    const result = await createChatCompletion(
      {
        model: "untrusted/arbitrary-model",
        messages: [{ role: "user", content: "ping" }],
      },
      { env: TEST_ENV, fetchImpl: fetchSpy as unknown as typeof fetch }
    );

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("MODEL_NOT_ALLOWED");
    }
  });

  it("redacts secrets if provider throws an error containing the key", async () => {
    const failingFetch = vi.fn().mockRejectedValue(
      new Error(`Upstream error with Bearer ${TEST_ENV.apiKey}`)
    );

    const result = await createChatCompletion(
      { messages: [{ role: "user", content: "hello" }] },
      { env: TEST_ENV, fetchImpl: failingFetch as unknown as typeof fetch }
    );

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("PROVIDER_ERROR");
      expect(result.message).not.toContain(TEST_ENV.apiKey);
      expect(result.message).toContain("[REDACTED]");
    }
  });

  it("handles abort timeouts cleanly", async () => {
    const abortError = new Error("aborted");
    abortError.name = "AbortError";
    const timeoutFetch = vi.fn().mockRejectedValue(abortError);

    const result = await checkOpenRouterConnectivity({
      env: TEST_ENV,
      fetchImpl: timeoutFetch as unknown as typeof fetch,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("TIMEOUT");
    }
  });

  it("parses valid chat completion and connectivity responses", async () => {
    const chatFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "gen-1",
          model: "openrouter/free",
          choices: [
            {
              index: 0,
              message: { role: "assistant", content: "pong" },
              finish_reason: "stop",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const chatResult = await createChatCompletion(
      { messages: [{ role: "user", content: "ping" }] },
      { env: TEST_ENV, fetchImpl: chatFetch as unknown as typeof fetch }
    );

    expect(chatResult.ok).toBe(true);
    if (chatResult.ok) {
      expect(chatResult.data.choices[0]?.message.content).toBe("pong");
    }

    const modelsFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({ data: [{ id: "openrouter/free" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    const check = await checkOpenRouterConnectivity({
      env: TEST_ENV,
      fetchImpl: modelsFetch as unknown as typeof fetch,
    });

    expect(check.ok).toBe(true);
    if (check.ok) {
      expect(check.data.reachable).toBe(true);
      expect(check.data.defaultModelAvailable).toBe(true);
      expect(check.data.modelCount).toBe(1);
    }
  });
});
