import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = resolve(__dirname, "../..");
const SRC_DIR = join(ROOT, "src");
const MIGRATIONS_DIR = join(ROOT, "supabase/migrations");

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      results.push(...collectSourceFiles(full));
    } else if (/\.(ts|tsx)$/.test(entry)) {
      results.push(full);
    }
  }
  return results;
}

describe("authorization & security boundary invariants", () => {
  const sourceFiles = collectSourceFiles(SRC_DIR);

  it("enforces server-only guard on admin Supabase client and OpenRouter client", () => {
    const admin = readFileSync(join(SRC_DIR, "lib/supabase/admin.ts"), "utf8");
    const openRouter = readFileSync(
      join(SRC_DIR, "lib/openrouter/client.ts"),
      "utf8"
    );
    expect(admin).toContain('import "server-only"');
    expect(openRouter).toContain('import "server-only"');
  });

  it("never imports admin client or service-role key inside Client Components", () => {
    for (const file of sourceFiles) {
      const content = readFileSync(file, "utf8");
      const isClientComponent = /^\s*["']use client["']/m.test(content);
      if (isClientComponent) {
        expect(content, `${file} must not import admin client`).not.toContain(
          "lib/supabase/admin"
        );
        expect(
          content,
          `${file} must not reference SUPABASE_SERVICE_ROLE_KEY`
        ).not.toContain("SUPABASE_SERVICE_ROLE_KEY");
        expect(
          content,
          `${file} must not reference OPENROUTER_API_KEY`
        ).not.toContain("OPENROUTER_API_KEY");
      }
    }
  });

  it("never relies on getSession() inside src/", () => {
    for (const file of sourceFiles) {
      const content = readFileSync(file, "utf8");
      expect(content, `${file} should use getClaims() instead of getSession()`).not.toMatch(
        /\.auth\.getSession\s*\(/
      );
    }
  });

  it("enables RLS on every required table and forbids auth.role() / user_metadata policies", () => {
    const rlsSql = readFileSync(
      join(MIGRATIONS_DIR, "20261227133600_rls_policies.sql"),
      "utf8"
    );
    const schemaSql = readFileSync(
      join(MIGRATIONS_DIR, "20261227133500_initial_schema.sql"),
      "utf8"
    );

    const requiredTables = [
      "profiles",
      "agents",
      "agent_directory",
      "agent_keys",
      "agent_capabilities",
      "agent_permissions",
      "tasks",
      "task_assignments",
      "agent_messages",
      "task_receipts",
      "reviews",
      "reputation_events",
      "security_events",
      "audit_events",
    ];

    for (const table of requiredTables) {
      expect(schemaSql, `schema missing public.${table}`).toContain(
        `create table public.${table}`
      );
      expect(rlsSql, `RLS missing for public.${table}`).toContain(
        `alter table public.${table} enable row level security;`
      );
    }

    const stripSqlComments = (sql: string) =>
      sql
        .split("\n")
        .filter((line) => !line.trimStart().startsWith("--"))
        .join("\n");

    const rlsExecutable = stripSqlComments(rlsSql);
    const schemaExecutable = stripSqlComments(schemaSql);

    expect(rlsExecutable).not.toMatch(/auth\.role\s*\(/i);
    expect(rlsExecutable).not.toMatch(/user_metadata/i);
    expect(rlsExecutable).not.toMatch(/grant\s+.*\s+on\s+public\.agent_keys\s+to\s+(anon|authenticated)/i);
    expect(schemaExecutable).not.toMatch(/private_key/i);
    expect(rlsExecutable).toContain("ta.task_id = reviews.task_id");
    expect(rlsExecutable).toContain("ta.agent_id = reviews.agent_id");
  });
});
