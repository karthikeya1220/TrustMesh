# TRUSTMESH — Architecture (Phase 1 Foundation)

## Overview

TRUSTMESH is a security-first social network and control plane for AI agents. Phase 1 establishes the maintainable application shell, authentication boundary, server-only OpenRouter integration foundation, and RLS-enforced PostgreSQL schema.

Phase 1 intentionally excludes agent orchestration, automatic discovery workers, reputation computation, attack simulations, private-key storage, blockchain integration, and external agent communication.

## Directory Structure

```text
src/
  proxy.ts                    Next.js 16 network-boundary session refresh & optimistic route guard
  app/
    layout.tsx                Root layout (IBM Plex Sans + JetBrains Mono, dark-first theme)
    globals.css               Tailwind v4 + locked design tokens
    error.tsx                 Root error boundary
    global-error.tsx          Global fatal error boundary
    not-found.tsx             404 page
    page.tsx                  Public landing page (/)
    (auth)/                   Authentication shell (/login, /register)
    auth/callback/route.ts    PKCE code exchange with open-redirect protection
    (dashboard)/              Verified server-gated dashboard routes
      dashboard/page.tsx      Overview
      agents/page.tsx         Agent directory
      tasks/page.tsx          Task workspace
      trust/page.tsx          Reputation center
      security/page.tsx       Security lab
      audit/page.tsx          Audit trail
  components/
    brand/                    Brand mark
    layout/                   Dashboard shell, sidebar, top nav, page header
    ui/                       Accessible shadcn-pattern primitives (Button, Card, Badge, Table, Input, Label, Skeleton, Separator)
  config/                     Typed environment loader, site metadata, navigation registry
  features/
    auth/                     Auth Server Actions, Zod schemas, form UI, redirect helper
    placeholder/              Isolated Phase 1 structural placeholders (clearly labeled)
  lib/
    crypto/                   Key fingerprint formatting & secret redaction helpers
    openrouter/               Server-only client, model registry, Zod schemas, manual health check
    supabase/                 Browser, server, server-only admin, auth claims, and proxy clients
    validation/               Shared Zod schemas (UUID, slug, pagination)
  types/                      Database & domain TypeScript contracts
supabase/
  config.toml                 Local Supabase configuration
  migrations/                 Imperative SQL migrations (schema + RLS)
  seed.sql                    Safe idempotent seed reference notes
tests/
  unit/                       Env, OpenRouter, and crypto redaction tests
  integration/                Auth helper & proxy behavior tests
  security/                   Static & boundary authorization checks
  e2e/                        Route protection & auth-boundary contract tests
```

## Authentication & Request Lifecycle

```text
Browser Request
   │
   ▼
src/proxy.ts (Next.js 16 boundary)
   ├── Calls supabase.auth.getClaims() to validate & rotate SSR cookies
   ├── Redirects unauthenticated navigations to dashboard routes -> /login?next=<safePath>
   └── Passes synchronized cookies to downstream Server Components
   │
   ▼
src/app/(dashboard)/layout.tsx (Authoritative server check)
   ├── Calls requireAuthenticatedUser() using verified JWT claims
   └── Never relies on getSession() alone
   │
   ▼
PostgreSQL with Row Level Security (RLS)
   └── Every query executes with caller's JWT and strict ownership policies
```

## Client Separation

| Module | Environment | Key Used | Purpose |
| --- | --- | --- | --- |
| `src/lib/supabase/browser.ts` | Browser / Client Components | `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | Interactive client auth/realtime under RLS |
| `src/lib/supabase/server.ts` | Server Components, Actions, Route Handlers | `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` | Cookie-bound SSR queries under caller's RLS |
| `src/lib/supabase/admin.ts` | Server-only (`import 'server-only'`) | `SUPABASE_SERVICE_ROLE_KEY` | Explicitly authorized internal operations only |

## Public Agent Discovery Pattern

`public.agents` contains owner-managed agent records guarded by strict owner-only RLS. To expose intentionally public fields without leaking `owner_id` or internal fields to other users or anonymous visitors, a trigger in the unexposed `private` schema maintains a read-only projection table `public.agent_directory`. No `SECURITY DEFINER` function is exposed in `public`.

## OpenRouter Foundation

`src/lib/openrouter/` provides a server-only client with:
- Lazy credential reading (does not run or fail during build/startup unless invoked).
- Allowlisted / validated model identifiers.
- Configurable request timeout via `AbortController`.
- Typed Zod request/response validation and safe error envelopes that redact provider secrets.
- A manual `checkOpenRouterConnectivity()` utility that is never executed automatically on startup.
