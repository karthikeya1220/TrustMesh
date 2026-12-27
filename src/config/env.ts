import { z } from "zod";

function decodeBase64UrlUtf8(segment: string): string {
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    "="
  );
  if (typeof globalThis.atob === "function") {
    return globalThis.atob(padded);
  }
  return Buffer.from(padded, "base64").toString("utf8");
}

/**
 * Detects legacy Supabase JWT-formatted service_role keys without ever logging or returning the key.
 */
export function isLegacyServiceRoleJwt(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const payloadSegment = parts[1];
  if (!payloadSegment) return false;

  try {
    const decoded = decodeBase64UrlUtf8(payloadSegment);
    const payload = JSON.parse(decoded) as { role?: unknown };
    return payload.role === "service_role";
  } catch {
    return false;
  }
}

const publicEnvSchema = z.object({
  NEXT_PUBLIC_APP_URL: z
    .url("NEXT_PUBLIC_APP_URL must be a valid URL")
    .default("http://localhost:3000"),
  NEXT_PUBLIC_SUPABASE_URL: z
    .url("NEXT_PUBLIC_SUPABASE_URL must be a valid URL")
    .refine(
      (value) => value.startsWith("https://") || value.startsWith("http://localhost") || value.startsWith("http://127.0.0.1"),
      "NEXT_PUBLIC_SUPABASE_URL must use HTTPS (or localhost/127.0.0.1 for local development)"
    ),
  NEXT_PUBLIC_SUPABASE_KEY: z
    .string()
    .trim()
    .min(1, "Supabase publishable or anon key is required")
    .refine(
      (value) => !value.startsWith("sb_secret_"),
      "Secret keys must never be placed in NEXT_PUBLIC_ environment variables"
    )
    .refine(
      (value) => !isLegacyServiceRoleJwt(value),
      "Legacy service_role JWT credentials must never be placed in NEXT_PUBLIC_ environment variables"
    ),
});

const serverAdminEnvSchema = z.object({
  SUPABASE_SERVICE_ROLE_KEY: z
    .string()
    .trim()
    .min(1, "SUPABASE_SERVICE_ROLE_KEY is required for admin operations"),
});

const openRouterEnvSchema = z.object({
  OPENROUTER_API_KEY: z
    .string()
    .trim()
    .min(1, "OPENROUTER_API_KEY is required"),
  OPENROUTER_BASE_URL: z
    .url("OPENROUTER_BASE_URL must be a valid URL")
    .refine(
      (value) => value.startsWith("https://"),
      "OPENROUTER_BASE_URL must use HTTPS"
    )
    .default("https://openrouter.ai/api/v1"),
  OPENROUTER_DEFAULT_MODEL: z
    .string()
    .trim()
    .min(3, "OPENROUTER_DEFAULT_MODEL must be a valid model identifier")
    .default("anthropic/claude-3.5-sonnet"),
  OPENROUTER_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(1000)
    .max(120000)
    .default(15000),
  OPENROUTER_APP_TITLE: z.string().trim().min(1).max(80).default("TRUSTMESH"),
});

export type PublicSupabaseEnv = {
  url: string;
  key: string;
  appUrl: string;
};

export type OpenRouterEnv = {
  apiKey: string;
  baseUrl: string;
  defaultModel: string;
  timeoutMs: number;
  appTitle: string;
};

type EnvSource = Record<string, string | undefined>;

export function parsePublicSupabaseEnv(source: EnvSource = process.env): PublicSupabaseEnv {
  const rawKey =
    source.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY ||
    source.NEXT_PUBLIC_SUPABASE_ANON_KEY ||
    "";

  const parsed = publicEnvSchema.safeParse({
    NEXT_PUBLIC_APP_URL: source.NEXT_PUBLIC_APP_URL || "http://localhost:3000",
    NEXT_PUBLIC_SUPABASE_URL: source.NEXT_PUBLIC_SUPABASE_URL,
    NEXT_PUBLIC_SUPABASE_KEY: rawKey,
  });

  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => issue.message).join("; ");
    throw new Error(`Invalid Supabase public environment configuration: ${details}`);
  }

  return {
    url: parsed.data.NEXT_PUBLIC_SUPABASE_URL,
    key: parsed.data.NEXT_PUBLIC_SUPABASE_KEY,
    appUrl: parsed.data.NEXT_PUBLIC_APP_URL,
  };
}

export function tryGetPublicSupabaseEnv(source: EnvSource = process.env): PublicSupabaseEnv | null {
  try {
    return parsePublicSupabaseEnv(source);
  } catch {
    return null;
  }
}

export function isSupabaseConfigured(source: EnvSource = process.env): boolean {
  return tryGetPublicSupabaseEnv(source) !== null;
}

export function parseServiceRoleKey(source: EnvSource = process.env): string {
  const parsed = serverAdminEnvSchema.safeParse({
    SUPABASE_SERVICE_ROLE_KEY: source.SUPABASE_SERVICE_ROLE_KEY,
  });

  if (!parsed.success) {
    throw new Error("Missing required SUPABASE_SERVICE_ROLE_KEY server environment variable");
  }

  return parsed.data.SUPABASE_SERVICE_ROLE_KEY;
}

export function parseOpenRouterEnv(source: EnvSource = process.env): OpenRouterEnv {
  const parsed = openRouterEnvSchema.safeParse({
    OPENROUTER_API_KEY: source.OPENROUTER_API_KEY,
    OPENROUTER_BASE_URL: source.OPENROUTER_BASE_URL || undefined,
    OPENROUTER_DEFAULT_MODEL: source.OPENROUTER_DEFAULT_MODEL || undefined,
    OPENROUTER_TIMEOUT_MS: source.OPENROUTER_TIMEOUT_MS || undefined,
    OPENROUTER_APP_TITLE: source.OPENROUTER_APP_TITLE || undefined,
  });

  if (!parsed.success) {
    const details = parsed.error.issues.map((issue) => issue.message).join("; ");
    throw new Error(`Invalid OpenRouter environment configuration: ${details}`);
  }

  return {
    apiKey: parsed.data.OPENROUTER_API_KEY,
    baseUrl: parsed.data.OPENROUTER_BASE_URL.replace(/\/+$/, ""),
    defaultModel: parsed.data.OPENROUTER_DEFAULT_MODEL,
    timeoutMs: parsed.data.OPENROUTER_TIMEOUT_MS,
    appTitle: parsed.data.OPENROUTER_APP_TITLE,
  };
}

export function isOpenRouterConfigured(source: EnvSource = process.env): boolean {
  try {
    parseOpenRouterEnv(source);
    return true;
  } catch {
    return false;
  }
}

export function isServiceRoleConfigured(source: EnvSource = process.env): boolean {
  return Boolean(source.SUPABASE_SERVICE_ROLE_KEY?.trim());
}
