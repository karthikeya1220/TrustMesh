-- =============================================================================
-- TRUSTMESH Phase 1 — Row Level Security (RLS) & Grants
-- Principles:
--   - RLS enabled on EVERY table in public.
--   - Explicit TO anon / TO authenticated clauses (never auth.role()).
--   - Cached (select auth.uid()) expressions.
--   - Both USING and WITH CHECK on UPDATE policies.
--   - No user_metadata claims used for authorization.
--   - Least-privilege grants: agent_keys & evidence writes revoked from clients.
-- =============================================================================

-- =============================================================================
-- Non-recursive ownership helpers in private schema
-- =============================================================================
create or replace function private.is_agent_owner(p_agent_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.agents a
    where a.id = p_agent_id
      and a.owner_id = (select auth.uid())
  );
$$;

create or replace function private.is_task_creator(p_task_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.tasks t
    where t.id = p_task_id
      and t.created_by = (select auth.uid())
  );
$$;

create or replace function private.is_assigned_agent_owner(p_task_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.task_assignments ta
    join public.agents a on a.id = ta.agent_id
    where ta.task_id = p_task_id
      and a.owner_id = (select auth.uid())
  );
$$;

revoke all on function private.is_agent_owner(uuid) from public, anon;
revoke all on function private.is_task_creator(uuid) from public, anon;
revoke all on function private.is_assigned_agent_owner(uuid) from public, anon;
grant usage on schema private to authenticated;
grant execute on function private.is_agent_owner(uuid) to authenticated;
grant execute on function private.is_task_creator(uuid) to authenticated;
grant execute on function private.is_assigned_agent_owner(uuid) to authenticated;

-- =============================================================================
-- Explicit least-privilege table grants
-- =============================================================================
revoke all on all tables in schema public from anon, authenticated;

-- Public agent discovery projection (intentionally public fields only)
grant select on public.agent_directory to anon, authenticated;

-- User-scoped tables
grant select, update on public.profiles to authenticated;
grant select, insert, update, delete on public.agents to authenticated;
grant select, insert, update, delete on public.agent_capabilities to authenticated;
grant select, insert, update, delete on public.agent_permissions to authenticated;
grant select, insert, update, delete on public.tasks to authenticated;
grant select, insert, update, delete on public.task_assignments to authenticated;
grant select, insert on public.agent_messages to authenticated;
grant select, insert on public.task_receipts to authenticated;
grant select, insert on public.reviews to authenticated;

-- Read-only evidence/reputation tables for authenticated owners
grant select on public.reputation_events to authenticated;
grant select on public.security_events to authenticated;
grant select on public.audit_events to authenticated;

-- public.agent_keys remains COMPLETELY revoked from anon and authenticated.

-- =============================================================================
-- Enable RLS on every application table
-- =============================================================================
alter table public.profiles enable row level security;
alter table public.agents enable row level security;
alter table public.agent_directory enable row level security;
alter table public.agent_keys enable row level security;
alter table public.agent_capabilities enable row level security;
alter table public.agent_permissions enable row level security;
alter table public.tasks enable row level security;
alter table public.task_assignments enable row level security;
alter table public.agent_messages enable row level security;
alter table public.task_receipts enable row level security;
alter table public.reviews enable row level security;
alter table public.reputation_events enable row level security;
alter table public.security_events enable row level security;
alter table public.audit_events enable row level security;

-- =============================================================================
-- 1. profiles
-- =============================================================================
create policy "profiles_select_own"
  on public.profiles for select
  to authenticated
  using (id = (select auth.uid()));

create policy "profiles_update_own"
  on public.profiles for update
  to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- =============================================================================
-- 2. agents (strict owner-only; public discovery uses agent_directory)
-- =============================================================================
create policy "agents_select_own"
  on public.agents for select
  to authenticated
  using (owner_id = (select auth.uid()));

create policy "agents_insert_own"
  on public.agents for insert
  to authenticated
  with check (owner_id = (select auth.uid()));

create policy "agents_update_own"
  on public.agents for update
  to authenticated
  using (owner_id = (select auth.uid()))
  with check (owner_id = (select auth.uid()));

create policy "agents_delete_own"
  on public.agents for delete
  to authenticated
  using (owner_id = (select auth.uid()));

-- =============================================================================
-- 2b. agent_directory (read-only public discovery projection)
-- =============================================================================
create policy "agent_directory_select_public"
  on public.agent_directory for select
  to anon, authenticated
  using (status = 'active');

-- =============================================================================
-- 3. agent_keys (deny-all for browser-accessible roles; service_role only)
-- =============================================================================
-- Intentionally no SELECT/INSERT/UPDATE/DELETE policies for anon or authenticated.

-- =============================================================================
-- 4. agent_capabilities
-- =============================================================================
create policy "agent_capabilities_select_own"
  on public.agent_capabilities for select
  to authenticated
  using (private.is_agent_owner(agent_id));

create policy "agent_capabilities_insert_own"
  on public.agent_capabilities for insert
  to authenticated
  with check (private.is_agent_owner(agent_id));

create policy "agent_capabilities_update_own"
  on public.agent_capabilities for update
  to authenticated
  using (private.is_agent_owner(agent_id))
  with check (private.is_agent_owner(agent_id));

create policy "agent_capabilities_delete_own"
  on public.agent_capabilities for delete
  to authenticated
  using (private.is_agent_owner(agent_id));

-- =============================================================================
-- 5. agent_permissions
-- =============================================================================
create policy "agent_permissions_select_own"
  on public.agent_permissions for select
  to authenticated
  using (private.is_agent_owner(agent_id));

create policy "agent_permissions_insert_own"
  on public.agent_permissions for insert
  to authenticated
  with check (
    private.is_agent_owner(agent_id)
    and granted_by = (select auth.uid())
  );

create policy "agent_permissions_update_own"
  on public.agent_permissions for update
  to authenticated
  using (private.is_agent_owner(agent_id))
  with check (
    private.is_agent_owner(agent_id)
    and granted_by = (select auth.uid())
  );

create policy "agent_permissions_delete_own"
  on public.agent_permissions for delete
  to authenticated
  using (private.is_agent_owner(agent_id));

-- =============================================================================
-- 6. tasks
-- =============================================================================
create policy "tasks_select_own_or_assigned"
  on public.tasks for select
  to authenticated
  using (
    created_by = (select auth.uid())
    or private.is_assigned_agent_owner(id)
  );

create policy "tasks_insert_own"
  on public.tasks for insert
  to authenticated
  with check (
    created_by = (select auth.uid())
    and status <> 'verified'
  );

create policy "tasks_update_own"
  on public.tasks for update
  to authenticated
  using (created_by = (select auth.uid()))
  with check (
    created_by = (select auth.uid())
    and status <> 'verified'
  );

create policy "tasks_delete_own"
  on public.tasks for delete
  to authenticated
  using (created_by = (select auth.uid()));

-- =============================================================================
-- 7. task_assignments
-- =============================================================================
create policy "task_assignments_select_participant"
  on public.task_assignments for select
  to authenticated
  using (
    private.is_task_creator(task_id)
    or private.is_agent_owner(agent_id)
  );

create policy "task_assignments_insert_task_creator"
  on public.task_assignments for insert
  to authenticated
  with check (
    private.is_task_creator(task_id)
    and assigned_by = (select auth.uid())
  );

create policy "task_assignments_update_participant"
  on public.task_assignments for update
  to authenticated
  using (
    private.is_task_creator(task_id)
    or private.is_agent_owner(agent_id)
  )
  with check (
    private.is_task_creator(task_id)
    or private.is_agent_owner(agent_id)
  );

create policy "task_assignments_delete_task_creator"
  on public.task_assignments for delete
  to authenticated
  using (private.is_task_creator(task_id));

-- =============================================================================
-- 8. agent_messages (append-only for task participants)
-- =============================================================================
create policy "agent_messages_select_participant"
  on public.agent_messages for select
  to authenticated
  using (
    private.is_task_creator(task_id)
    or private.is_assigned_agent_owner(task_id)
  );

create policy "agent_messages_insert_participant"
  on public.agent_messages for insert
  to authenticated
  with check (
    (
      private.is_task_creator(task_id)
      or private.is_assigned_agent_owner(task_id)
    )
    and (
      sender_profile_id is null
      or sender_profile_id = (select auth.uid())
    )
    and (
      sender_agent_id is null
      or private.is_agent_owner(sender_agent_id)
    )
  );

-- =============================================================================
-- 9. task_receipts (clients may only insert pending; no UPDATE/DELETE)
-- =============================================================================
create policy "task_receipts_select_participant"
  on public.task_receipts for select
  to authenticated
  using (
    private.is_task_creator(task_id)
    or private.is_agent_owner(submitted_by_agent_id)
  );

create policy "task_receipts_insert_pending_only"
  on public.task_receipts for insert
  to authenticated
  with check (
    private.is_agent_owner(submitted_by_agent_id)
    and private.is_assigned_agent_owner(task_id)
    and status = 'pending'
    and approved_at is null
    and approved_by is null
  );

-- =============================================================================
-- 10. reviews (immutable; task creator reviews assigned agent)
-- =============================================================================
create policy "reviews_select_reviewer_or_agent_owner"
  on public.reviews for select
  to authenticated
  using (
    reviewer_id = (select auth.uid())
    or private.is_agent_owner(agent_id)
  );

create policy "reviews_insert_task_creator"
  on public.reviews for insert
  to authenticated
  with check (
    reviewer_id = (select auth.uid())
    and private.is_task_creator(task_id)
    and exists (
      select 1
      from public.task_assignments ta
      where ta.task_id = reviews.task_id
        and ta.agent_id = reviews.agent_id
    )
  );

-- =============================================================================
-- 11. reputation_events (read-only for agent owner; server-only writes)
-- =============================================================================
create policy "reputation_events_select_agent_owner"
  on public.reputation_events for select
  to authenticated
  using (private.is_agent_owner(agent_id));

-- =============================================================================
-- 12. security_events (read-only for owner/profile; server-only writes)
-- =============================================================================
create policy "security_events_select_own"
  on public.security_events for select
  to authenticated
  using (
    profile_id = (select auth.uid())
    or (agent_id is not null and private.is_agent_owner(agent_id))
  );

-- =============================================================================
-- 13. audit_events (read-only for actor/owner; server-only writes)
-- =============================================================================
create policy "audit_events_select_own"
  on public.audit_events for select
  to authenticated
  using (
    actor_profile_id = (select auth.uid())
    or (actor_agent_id is not null and private.is_agent_owner(actor_agent_id))
  );
