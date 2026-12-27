import { z } from "zod";

export const ORCHESTRATION_ROLES = ["scout", "analyst", "auditor"] as const;
export type OrchestrationRole = (typeof ORCHESTRATION_ROLES)[number];

export const capabilityKeySchema = z
  .string()
  .trim()
  .regex(
    /^[a-z][a-z0-9_.:-]{1,63}$/,
    "Capability key must match lowercase identifier format"
  );

export const taskConstraintsSchema = z
  .object({
    max_themes: z.number().int().min(1).max(10).optional(),
    require_audit_pass: z.boolean().optional(),
  })
  .strict();

export const createTaskBodySchema = z
  .object({
    title: z.string().trim().min(3).max(140),
    description: z.string().trim().min(10).max(4000),
    required_capabilities: z.array(capabilityKeySchema).min(1).max(10),
    constraints: taskConstraintsSchema.optional(),
    visibility: z.enum(["private", "organization", "public"]).optional(),
    priority: z.enum(["low", "medium", "high", "critical"]).optional(),
  })
  .strict();

export const scoutOutputSchema = z.object({
  themes: z
    .array(
      z.object({
        name: z.string().min(1).max(120),
        summary: z.string().min(1).max(500),
        evidence: z.array(z.string().min(1).max(400)).min(1).max(10),
      })
    )
    .min(1)
    .max(10),
  notes: z.string().max(1000).optional(),
});

export const analystOutputSchema = z.object({
  rankings: z
    .array(
      z.object({
        theme: z.string().min(1).max(120),
        count: z.number().int().min(0),
        percentage: z.number().min(0).max(100),
        priority: z.enum(["low", "medium", "high", "critical"]),
        rationale: z.string().min(1).max(500),
      })
    )
    .min(1)
    .max(10),
  total_items_analyzed: z.number().int().min(1),
});

export const auditorOutputSchema = z.object({
  passed: z.boolean(),
  unsupported_claims: z.array(z.string().max(400)).max(20),
  calculation_issues: z.array(z.string().max(400)).max(20),
  summary: z.string().min(1).max(1000),
});

export type CreateTaskBody = z.infer<typeof createTaskBodySchema>;
export type ScoutOutput = z.infer<typeof scoutOutputSchema>;
export type AnalystOutput = z.infer<typeof analystOutputSchema>;
export type AuditorOutput = z.infer<typeof auditorOutputSchema>;
