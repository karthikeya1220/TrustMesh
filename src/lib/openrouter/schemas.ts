import { z } from "zod";

export const openRouterModelIdSchema = z
  .string()
  .trim()
  .regex(
    /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._:-]*$/i,
    "Model ID must use provider/model format"
  );

export const openRouterMessageSchema = z.object({
  role: z.enum(["system", "user", "assistant"]),
  content: z.string().min(1).max(32000),
});

export const openRouterChatRequestSchema = z.object({
  model: openRouterModelIdSchema.optional(),
  messages: z.array(openRouterMessageSchema).min(1).max(40),
  temperature: z.number().min(0).max(2).optional(),
  max_tokens: z.number().int().min(1).max(8192).optional(),
  reasoning: z.object({ enabled: z.boolean() }).optional(),
});

export const openRouterChatResponseSchema = z.object({
  id: z.string(),
  model: z.string(),
  choices: z
    .array(
      z.object({
        index: z.number().int().nonnegative(),
        message: z.object({
          role: z.string(),
          content: z.string().nullable().optional(),
        }),
        finish_reason: z.string().nullable().optional(),
      })
    )
    .min(1),
  usage: z
    .object({
      prompt_tokens: z.number().int().nonnegative().optional(),
      completion_tokens: z.number().int().nonnegative().optional(),
      total_tokens: z.number().int().nonnegative().optional(),
    })
    .optional(),
});

export const openRouterModelsResponseSchema = z.object({
  data: z.array(
    z.object({
      id: z.string(),
      name: z.string().optional(),
      context_length: z.number().int().positive().optional(),
    })
  ),
});

export type OpenRouterMessage = z.infer<typeof openRouterMessageSchema>;
export type OpenRouterChatRequest = z.infer<typeof openRouterChatRequestSchema>;
export type OpenRouterChatResponse = z.infer<typeof openRouterChatResponseSchema>;

export type OpenRouterErrorCode =
  | "NOT_CONFIGURED"
  | "INVALID_REQUEST"
  | "MODEL_NOT_ALLOWED"
  | "TIMEOUT"
  | "PROVIDER_ERROR"
  | "INVALID_RESPONSE";

export interface OpenRouterFailure {
  ok: false;
  code: OpenRouterErrorCode;
  message: string;
  status?: number;
}

export interface OpenRouterSuccess<T> {
  ok: true;
  data: T;
  latencyMs: number;
}

export type OpenRouterResult<T> = OpenRouterSuccess<T> | OpenRouterFailure;
