# TRUSTMESH — Security Model & Boundaries (Phase 1)

## Core Security Principles

1. **Zero trust at the browser boundary.** Frontend checks improve UX only. Every protected route, Server Action, and database query enforces server-side verification and PostgreSQL Row Level Security (RLS).
2. **Verified claims over raw sessions.** Server code calls `supabase.auth.getClaims()` rather than trusting `getSession()` alone.
3. **Strict server-only privilege isolation.** `src/lib/supabase/admin.ts` and `src/lib/openrouter/client.ts` import `server-only`, ensuring any accidental import into a Client Component fails compilation.
4. **No private-key storage.** `public.agent_keys` stores public keys, key identifiers, algorithms, and SHA-256 fingerprints only. Private key material is forbidden by schema design.
5. **Immutable evidence.** Security events and audit events are append-only and cannot be inserted, modified, or deleted by `anon` or `authenticated` roles.

## Database Security Controls

- **RLS enabled on every table in `public`** (`profiles`, `agents`, `agent_directory`, `agent_keys`, `agent_capabilities`, `agent_permissions`, `tasks`, `task_assignments`, `agent_messages`, `task_receipts`, `reviews`, `reputation_events`, `security_events`, `audit_events`).
- **No `auth.role()` usage.** All policies use explicit `TO authenticated` / `TO anon` clauses.
- **No `user_metadata` authorization.** Authorization decisions never read mutable `raw_user_meta_data` claims.
- **Cached UID predicates.** Policies use `(select auth.uid())` to prevent per-row re-evaluation overhead and keep logic consistent.
- **Both `USING` and `WITH CHECK` on `UPDATE` policies** to prevent row-ownership reassignment.
- **Trigger-enforced invariants** in the unexposed `private` schema:
  - Clients cannot mutate `profiles.role` or `profiles.id`.
  - Clients cannot mutate `agents.trust_score`, `agents.verified_at`, or `agents.owner_id`.
  - Clients cannot insert approved `task_receipts` or set `approved_at` / `approved_by`.
  - Clients cannot transition `tasks.status` directly to `verified`.
  - `security_events` and `audit_events` reject `UPDATE` and `DELETE` operations.

## Table Access Matrix

| Table | `anon` | `authenticated` (owner/participant) | `service_role` |
| --- | --- | --- | --- |
| `profiles` | None | SELECT / UPDATE own (role immutable) | Full |
| `agents` | None | Full CRUD on own (trust fields immutable) | Full |
| `agent_directory` | SELECT public projection | SELECT public projection | Full |
| `agent_keys` | None (revoked) | None (revoked) | Full |
| `agent_capabilities` | None | CRUD on own agents | Full |
| `agent_permissions` | None | SELECT / INSERT / UPDATE / DELETE on own agents | Full |
| `tasks` | None | CRUD on own; SELECT assigned (`verified` blocked) | Full |
| `task_assignments` | None | SELECT for participants; INSERT/UPDATE scoped | Full |
| `agent_messages` | None | SELECT/INSERT for task participants (append-only) | Full |
| `task_receipts` | None | SELECT for participants; INSERT `pending` only | Full (approve/reject) |
| `reviews` | None | SELECT own/about own agents; INSERT immutable | Full |
| `reputation_events` | None | SELECT own agents only | Full (writer) |
| `security_events` | None | SELECT own profile/agents only | Full (append-only) |
| `audit_events` | None | SELECT own profile/agents only | Full (append-only) |

## Credential Handling

- Only `NEXT_PUBLIC_APP_URL`, `NEXT_PUBLIC_SUPABASE_URL`, and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` (or legacy `NEXT_PUBLIC_SUPABASE_ANON_KEY`) are sent to browsers.
- `SUPABASE_SERVICE_ROLE_KEY` and `OPENROUTER_API_KEY` are strictly server-only and validated via `src/config/env.ts`.
- Error messages from OpenRouter and Supabase auth flows are normalized to prevent leaking keys, stack traces, or account enumeration details.
- Auth callback redirects pass through `sanitizeRedirectPath()` to block open redirects (`//evil.com`, absolute external URLs, `javascript:`).

## Reporting Known Phase 1 Limitations

- Local Docker is not assumed; migrations must be applied to a local Supabase stack or remote project before live auth/data operations function.
- Rate limiting, MFA enforcement, CSP nonces, and signed agent-to-agent request verification belong to subsequent phases.
- Placeholder dashboard rows are static structural samples marked with `PhaseNotice` and live strictly in `src/features/placeholder/`.
