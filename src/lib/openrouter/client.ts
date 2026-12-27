import "server-only";

import { parseOpenRouterEnv, type OpenRouterEnv } from "@/config/env";
import { redactSensitiveText } from "@/lib/crypto/redaction";
import { resolveModelId } from "./models";
import {
  openRouterChatRequestSchema,
  openRouterChatResponseSchema,
  openRouterModelsResponseSchema,
  type OpenRouterChatRequest,
  type OpenRouterChatResponse,
  type OpenRouterResult,
} from "./schemas";

interface ClientOptions {
  env?: OpenRouterEnv;
  fetchImpl?: typeof fetch;
  enforceModelAllowlist?: boolean;
}

function getSafeEnv(override?: OpenRouterEnv): OpenRouterResult<OpenRouterEnv> {
  if (override) {
    return { ok: true, data: override, latencyMs: 0 };
  }
  try {
    return { ok: true, data: parseOpenRouterEnv(), latencyMs: 0 };
  } catch (err) {
    return {
      ok: false,
      code: "NOT_CONFIGURED",
      message: redactSensitiveText(
        err instanceof Error ? err.message : "OpenRouter is not configured"
      ),
    };
  }
}

async function executeWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  fetchImpl: typeof fetch
): Promise<{ response: Response; latencyMs: number }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  const startedAt = Date.now();

  try {
    const response = await fetchImpl(url, {
      ...init,
      signal: controller.signal,
      cache: "no-store",
    });
    return { response, latencyMs: Date.now() - startedAt };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Server-only single-turn/multi-turn OpenRouter chat completion primitive.
 * Intentionally contains no agent orchestration, retries, or tool execution loops.
 */
export async function createChatCompletion(
  input: OpenRouterChatRequest,
  options: ClientOptions = {}
): Promise<OpenRouterResult<OpenRouterChatResponse>> {
  const envResult = getSafeEnv(options.env);
  if (!envResult.ok) return envResult;

  const parsedRequest = openRouterChatRequestSchema.safeParse(input);
  if (!parsedRequest.success) {
    return {
      ok: false,
      code: "INVALID_REQUEST",
      message: parsedRequest.error.issues.map((i) => i.message).join("; "),
    };
  }

  const modelResult = resolveModelId(
    parsedRequest.data.model,
    envResult.data.defaultModel,
    { enforceAllowlist: options.enforceModelAllowlist ?? true }
  );
  if (!modelResult.ok) {
    return {
      ok: false,
      code: "MODEL_NOT_ALLOWED",
      message: modelResult.message,
    };
  }

  const fetchImpl = options.fetchImpl ?? fetch;

  try {
    const { response, latencyMs } = await executeWithTimeout(
      `${envResult.data.baseUrl}/chat/completions`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${envResult.data.apiKey}`,
          "Content-Type": "application/json",
          "X-Title": envResult.data.appTitle,
        },
        body: JSON.stringify({
          ...parsedRequest.data,
          model: modelResult.model,
        }),
      },
      envResult.data.timeoutMs,
      fetchImpl
    );

    if (!response.ok) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        status: response.status,
        message: `OpenRouter request failed with HTTP ${response.status}`,
      };
    }

    const json: unknown = await response.json();
    const parsedResponse = openRouterChatResponseSchema.safeParse(json);

    if (!parsedResponse.success) {
      return {
        ok: false,
        code: "INVALID_RESPONSE",
        message: "OpenRouter returned an unexpected response payload",
      };
    }

    return { ok: true, data: parsedResponse.data, latencyMs };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return {
        ok: false,
        code: "TIMEOUT",
        message: `OpenRouter request timed out after ${envResult.data.timeoutMs}ms`,
      };
    }

    return {
      ok: false,
      code: "PROVIDER_ERROR",
      message: redactSensitiveText(
        err instanceof Error ? err.message : "OpenRouter provider failure"
      ),
    };
  }
}

export interface OpenRouterConnectivityReport {
  reachable: true;
  modelCount: number;
  defaultModelAvailable: boolean;
}

/**
 * Manual connectivity check utility.
 * NEVER call automatically during application startup or page rendering.
 */
export async function checkOpenRouterConnectivity(
  options: ClientOptions = {}
): Promise<OpenRouterResult<OpenRouterConnectivityReport>> {
  const envResult = getSafeEnv(options.env);
  if (!envResult.ok) return envResult;

  const fetchImpl = options.fetchImpl ?? fetch;

  try {
    const { response, latencyMs } = await executeWithTimeout(
      `${envResult.data.baseUrl}/models`,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${envResult.data.apiKey}`,
          "X-Title": envResult.data.appTitle,
        },
      },
      envResult.data.timeoutMs,
      fetchImpl
    );

    if (!response.ok) {
      return {
        ok: false,
        code: "PROVIDER_ERROR",
        status: response.status,
        message: `OpenRouter connectivity check failed with HTTP ${response.status}`,
      };
    }

    const json: unknown = await response.json();
    const parsed = openRouterModelsResponseSchema.safeParse(json);

    if (!parsed.success) {
      return {
        ok: false,
        code: "INVALID_RESPONSE",
        message: "OpenRouter models endpoint returned an unexpected payload",
      };
    }

    const defaultModelAvailable = parsed.data.data.some(
      (model) => model.id === envResult.data.defaultModel
    );

    return {
      ok: true,
      latencyMs,
      data: {
        reachable: true,
        modelCount: parsed.data.data.length,
        defaultModelAvailable,
      },
    };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      return {
        ok: false,
        code: "TIMEOUT",
        message: `OpenRouter connectivity check timed out after ${envResult.data.timeoutMs}ms`,
      };
    }

    return {
      ok: false,
      code: "PROVIDER_ERROR",
      message: redactSensitiveText(
        err instanceof Error ? err.message : "OpenRouter connectivity check failed"
      ),
    };
  }
}
