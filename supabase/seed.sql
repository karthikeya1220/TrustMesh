-- =============================================================================
-- TRUSTMESH Phase 1 — Safe, Idempotent Seed Script
-- =============================================================================
-- Phase 1 intentionally avoids inserting fake user accounts, credentials,
-- fabricated trust scores, or synthetic security/audit evidence into auth.users
-- or production tables.
--
-- To verify migrations and RLS locally after starting Supabase:
--   1. Register two test accounts via /register (or Supabase Auth Studio).
--   2. Confirm private.handle_new_user() creates matching public.profiles rows.
--   3. Create an agent owned by User A with visibility = 'public' and status = 'active'.
--   4. Verify User B can read only public projection fields via public.agent_directory,
--      and cannot read User A's private records in public.agents or public.agent_keys.
--
-- This script performs a harmless assertion verifying all Phase 1 tables exist
-- with Row Level Security enabled.

do $$
declare
  required_tables text[] := array[
    'profiles',
    'agents',
    'agent_directory',
    'agent_keys',
    'agent_capabilities',
    'agent_permissions',
    'tasks',
    'task_assignments',
    'agent_messages',
    'task_receipts',
    'reviews',
    'reputation_events',
    'security_events',
    'audit_events'
  ];
  tbl text;
  rls_enabled boolean;
begin
  foreach tbl in array required_tables loop
    select c.relrowsecurity
      into rls_enabled
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relname = tbl;

    if rls_enabled is distinct from true then
      raise exception 'RLS check failed for public.% (relrowsecurity = %)', tbl, rls_enabled;
    end if;
  end loop;
end;
$$;
