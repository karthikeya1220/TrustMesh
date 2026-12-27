import { z } from "zod";

export const uuidSchema = z.uuid("Must be a valid UUID");

export const slugSchema = z
  .string()
  .trim()
  .min(3, "Slug must be at least 3 characters")
  .max(48, "Slug must be 48 characters or fewer")
  .regex(
    /^[a-z0-9](?:[a-z0-9-]{1,46}[a-z0-9])?$/,
    "Slug must use lowercase letters, digits, and hyphens only"
  );

export const sha256HexSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(/^[a-f0-9]{64}$/, "Must be a 64-character lowercase SHA-256 hex digest");

export const paginationSchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  offset: z.coerce.number().int().min(0).default(0),
});

export type PaginationParams = z.infer<typeof paginationSchema>;
