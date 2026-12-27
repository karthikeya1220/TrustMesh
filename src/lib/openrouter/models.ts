import { openRouterModelIdSchema } from "./schemas";

export interface OpenRouterModelSpec {
  id: string;
  label: string;
  provider: string;
  tier: "standard" | "reasoning" | "fast";
}

export const OPENROUTER_ALLOWED_MODELS: readonly OpenRouterModelSpec[] = [
  {
    id: "openrouter/free",
    label: "Free Models Router",
    provider: "OpenRouter",
    tier: "fast",
  },
  {
    id: "google/gemma-4-31b-it:free",
    label: "Gemma 4 31B (free)",
    provider: "Google",
    tier: "standard",
  },
  {
    id: "google/gemma-4-26b-a4b-it:free",
    label: "Gemma 4 26B A4B (free)",
    provider: "Google",
    tier: "fast",
  },
  {
    id: "nvidia/nemotron-3.5-lightning:free",
    label: "Nemotron 3.5 Lightning (free)",
    provider: "NVIDIA",
    tier: "fast",
  },
  {
    id: "nvidia/nemotron-3-ultra-550b-a55b:free",
    label: "Nemotron 3 Ultra (free)",
    provider: "NVIDIA",
    tier: "reasoning",
  },
  {
    id: "z-ai/glm-5.3:free",
    label: "GLM 5.3 (free)",
    provider: "Z.ai",
    tier: "standard",
  },
] as const;

const ALLOWED_MODEL_IDS = new Set(OPENROUTER_ALLOWED_MODELS.map((m) => m.id));

export function isAllowedModel(modelId: string): boolean {
  return ALLOWED_MODEL_IDS.has(modelId);
}

/**
 * Resolves a model ID against format validation and the optional allowlist.
 * Custom models configured explicitly via OPENROUTER_DEFAULT_MODEL must still match provider/model syntax.
 */
export function resolveModelId(
  requestedModel: string | undefined,
  defaultModel: string,
  options?: { enforceAllowlist?: boolean }
): { ok: true; model: string } | { ok: false; message: string } {
  const candidate = (requestedModel ?? defaultModel).trim();
  const parsed = openRouterModelIdSchema.safeParse(candidate);

  if (!parsed.success) {
    return {
      ok: false,
      message: "Invalid OpenRouter model identifier format",
    };
  }

  if (options?.enforceAllowlist && !isAllowedModel(parsed.data)) {
    return {
      ok: false,
      message: `Model "${parsed.data}" is not in the configured allowlist`,
    };
  }

  return { ok: true, model: parsed.data };
}
