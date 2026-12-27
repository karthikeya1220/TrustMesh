-- =============================================================================
-- TRUSTMESH Phase 1.6 — Forward-Only Security Hardening Migration
-- Remediates: C-01, H-01, H-02, H-03, H-04, H-05
-- Does NOT modify previous migrations or disable RLS/triggers.
-- =============================================================================

-- =============================================================================
-- 1. Client-context helper & SECURITY DEFINER hygiene (H-05)
-- =============================================================================
-- Checks BOTH current_user and PostgREST JWT role claim so future
-- SECURITY DEFINER RPCs executing on behalf of a client cannot bypass guards.
create or replace function private.is_client_request()
returns boolean
language sql
stable
set search_path = ''
as $$
  select (
    current_user in ('authenticated', 'anon')
    or coalesce(nullif(current_setting('request.jwt.claim.role', true), ''), '') in ('authenticated', 'anon')
  );
$$;

revoke all on function private.is_client_request() from public, anon;
grant execute on function private.is_client_request() to authenticated;

-- Explicitly revoke EXECUTE from PUBLIC/anon/authenticated on internal trigger functions
revoke all on function private.handle_new_user() from public, anon, authenticated;
revoke all on function private.sync_agent_directory() from public, anon, authenticated;
revoke all on function private.touch_updated_at() from public, anon, authenticated;
revoke all on function private.prevent_evidence_mutation() from public, anon, authenticated;
revoke all on function private.guard_profile_immutable_fields() from public, anon, authenticated;
revoke all on function private.guard_agent_server_fields() from public, anon, authenticated;
revoke all on function private.guard_task_verification() from public, anon, authenticated;
revoke all on function private.guard_receipt_insert() from public, anon, authenticated;

-- Tighten ownership helpers with explicit auth.uid() IS NOT NULL short-circuit
create or replace function private.is_agent_owner(p_agent_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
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
  select (select auth.uid()) is not null
    and exists (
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
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.task_assignments ta
      join public.agents a on a.id = ta.agent_id
      where ta.task_id = p_task_id
        and a.owner_id = (select auth.uid())
        and ta.status in ('proposed', 'accepted', 'active', 'completed')
    );
$$;

-- New helper: exact agent-to-task assignment check (H-02, H-03)
create or replace function private.is_agent_assigned_to_task(
  p_agent_id uuid,
  p_task_id uuid
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.task_assignments ta
      where ta.agent_id = p_agent_id
        and ta.task_id = p_task_id
        and ta.status in ('proposed', 'accepted', 'active')
    );
$$;

-- =============================================================================
-- 1b. Archival / soft-delete columns (referenced by helpers & triggers below)
-- =============================================================================
alter table public.profiles
  add column if not exists archived_at timestamptz,
  add column if not exists anonymized_at timestamptz;

alter table public.agents
  add column if not exists archived_at timestamptz;

alter table public.tasks
  add column if not exists archived_at timestamptz;

create index if not exists agents_active_idx
  on public.agents (owner_id)
  where archived_at is null;

create index if not exists tasks_active_idx
  on public.tasks (created_by)
  where archived_at is null;

-- New helper: agent eligibility for task assignment (H-01)
-- Allows: caller's own non-revoked/non-archived agent OR a published active public agent.
-- Rejects: private, draft, paused (non-owned), revoked, archived, or nonexistent agents.
create or replace function private.is_assignable_agent(p_agent_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and exists (
      select 1
      from public.agents a
      where a.id = p_agent_id
        and a.archived_at is null
        and a.status <> 'revoked'
        and (
          a.owner_id = (select auth.uid())
          or (a.visibility = 'public' and a.status = 'active')
        )
    );
$$;

revoke all on function private.is_agent_assigned_to_task(uuid, uuid) from public, anon;
revoke all on function private.is_assignable_agent(uuid) from public, anon;
grant execute on function private.is_agent_assigned_to_task(uuid, uuid) to authenticated;
grant execute on function private.is_assignable_agent(uuid) to authenticated;

-- Update directory sync so archived agents are immediately removed from public discovery
create or replace function private.sync_agent_directory()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'DELETE' then
    delete from public.agent_directory where agent_id = old.id;
    return old;
  end if;

  if new.visibility = 'public' and new.status = 'active' and new.archived_at is null then
    insert into public.agent_directory (
      agent_id, slug, display_name, summary, category, status, trust_score, verified_at, updated_at
    )
    values (
      new.id, new.slug, new.display_name, new.summary, new.category, new.status, new.trust_score, new.verified_at, now()
    )
    on conflict (agent_id) do update set
      slug = excluded.slug,
      display_name = excluded.display_name,
      summary = excluded.summary,
      category = excluded.category,
      status = excluded.status,
      trust_score = excluded.trust_score,
      verified_at = excluded.verified_at,
      updated_at = now();
  else
    delete from public.agent_directory where agent_id = new.id;
  end if;

  return new;
end;
$$;

revoke all on function private.sync_agent_directory() from public, anon, authenticated;

-- Make reputation_events append-only & immutable (matching security_events & audit_events)
create trigger reputation_events_immutable
  before update or delete on public.reputation_events
  for each row execute function private.prevent_evidence_mutation();

-- Replace destructive CASCADE / conflicting SET NULL foreign keys with RESTRICT
-- so evidence attribution is preserved and archival/soft-delete is required instead.
alter table public.agents
  drop constraint agents_owner_id_fkey,
  add constraint agents_owner_id_fkey
    foreign key (owner_id) references public.profiles (id) on delete restrict;

alter table public.tasks
  drop constraint tasks_created_by_fkey,
  add constraint tasks_created_by_fkey
    foreign key (created_by) references public.profiles (id) on delete restrict;

alter table public.task_assignments
  drop constraint task_assignments_task_id_fkey,
  add constraint task_assignments_task_id_fkey
    foreign key (task_id) references public.tasks (id) on delete restrict,
  drop constraint task_assignments_agent_id_fkey,
  add constraint task_assignments_agent_id_fkey
    foreign key (agent_id) references public.agents (id) on delete restrict;

alter table public.agent_messages
  drop constraint agent_messages_task_id_fkey,
  add constraint agent_messages_task_id_fkey
    foreign key (task_id) references public.tasks (id) on delete restrict,
  drop constraint agent_messages_sender_agent_id_fkey,
  add constraint agent_messages_sender_agent_id_fkey
    foreign key (sender_agent_id) references public.agents (id) on delete restrict,
  drop constraint agent_messages_sender_profile_id_fkey,
  add constraint agent_messages_sender_profile_id_fkey
    foreign key (sender_profile_id) references public.profiles (id) on delete restrict,
  drop constraint agent_messages_recipient_agent_id_fkey,
  add constraint agent_messages_recipient_agent_id_fkey
    foreign key (recipient_agent_id) references public.agents (id) on delete restrict;

alter table public.reviews
  drop constraint reviews_task_id_fkey,
  add constraint reviews_task_id_fkey
    foreign key (task_id) references public.tasks (id) on delete restrict,
  drop constraint reviews_reviewer_id_fkey,
  add constraint reviews_reviewer_id_fkey
    foreign key (reviewer_id) references public.profiles (id) on delete restrict,
  drop constraint reviews_agent_id_fkey,
  add constraint reviews_agent_id_fkey
    foreign key (agent_id) references public.agents (id) on delete restrict;

alter table public.reputation_events
  drop constraint reputation_events_agent_id_fkey,
  add constraint reputation_events_agent_id_fkey
    foreign key (agent_id) references public.agents (id) on delete restrict;

alter table public.security_events
  drop constraint security_events_agent_id_fkey,
  add constraint security_events_agent_id_fkey
    foreign key (agent_id) references public.agents (id) on delete restrict,
  drop constraint security_events_profile_id_fkey,
  add constraint security_events_profile_id_fkey
    foreign key (profile_id) references public.profiles (id) on delete restrict;

alter table public.audit_events
  drop constraint audit_events_actor_profile_id_fkey,
  add constraint audit_events_actor_profile_id_fkey
    foreign key (actor_profile_id) references public.profiles (id) on delete restrict,
  drop constraint audit_events_actor_agent_id_fkey,
  add constraint audit_events_actor_agent_id_fkey
    foreign key (actor_agent_id) references public.agents (id) on delete restrict;

-- Disallow hard DELETE on agents, tasks, and task_assignments from clients (use archival/revoke)
drop policy if exists "agents_delete_own" on public.agents;
drop policy if exists "tasks_delete_own" on public.tasks;
drop policy if exists "task_assignments_delete_task_creator" on public.task_assignments;

revoke delete on public.agents from authenticated;
revoke delete on public.tasks from authenticated;
revoke delete on public.task_assignments from authenticated;

-- =============================================================================
-- 3. Composite foreign keys binding receipts & reviews (H-02)
-- =============================================================================
alter table public.task_assignments
  add constraint task_assignments_composite_unique
    unique (id, task_id, agent_id);

alter table public.task_receipts
  add constraint task_receipts_composite_unique
    unique (id, task_id, submitted_by_agent_id);

alter table public.task_receipts
  drop constraint task_receipts_task_id_fkey,
  add constraint task_receipts_task_id_fkey
    foreign key (task_id) references public.tasks (id) on delete restrict,
  drop constraint task_receipts_assignment_id_fkey,
  drop constraint task_receipts_submitted_by_agent_id_fkey,
  add constraint task_receipts_assignment_composite_fkey
    foreign key (assignment_id, task_id, submitted_by_agent_id)
    references public.task_assignments (id, task_id, agent_id)
    on delete restrict;

alter table public.reviews
  drop constraint reviews_receipt_id_fkey,
  add constraint reviews_receipt_composite_fkey
    foreign key (receipt_id, task_id, agent_id)
    references public.task_receipts (id, task_id, submitted_by_agent_id)
    on delete restrict;

-- =============================================================================
-- 4. Upgrade guard triggers to use private.is_client_request() (H-05, C-01, H-03)
-- =============================================================================
create or replace function private.guard_profile_immutable_fields()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.id is distinct from old.id then
      raise exception 'Profile identifier cannot be modified';
    end if;
    if new.role is distinct from old.role then
      raise exception 'Profile role is server-managed and cannot be modified by clients';
    end if;
    if new.archived_at is distinct from old.archived_at then
      raise exception 'Profile archival is server-managed';
    end if;
    if new.anonymized_at is distinct from old.anonymized_at then
      raise exception 'Profile anonymization is server-managed';
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.guard_agent_server_fields()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if tg_op = 'INSERT' then
      new.trust_score := 0.00;
      new.verified_at := null;
      new.archived_at := null;
    elsif tg_op = 'UPDATE' then
      if new.id is distinct from old.id then
        raise exception 'Agent identifier cannot be modified';
      end if;
      if new.owner_id is distinct from old.owner_id then
        raise exception 'Agent owner_id cannot be reassigned by clients';
      end if;
      if new.trust_score is distinct from old.trust_score then
        raise exception 'Agent trust_score is server-managed and cannot be modified by clients';
      end if;
      if new.verified_at is distinct from old.verified_at then
        raise exception 'Agent verified_at is server-managed and cannot be modified by clients';
      end if;
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.guard_task_verification()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.status = 'verified' and (tg_op = 'INSERT' or old.status is distinct from 'verified') then
      raise exception 'Tasks can only be marked verified by server-side receipt verification';
    end if;
    if tg_op = 'UPDATE' then
      if new.id is distinct from old.id then
        raise exception 'Task identifier cannot be modified';
      end if;
      if new.created_by is distinct from old.created_by then
        raise exception 'Task creator cannot be reassigned by clients';
      end if;
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.guard_receipt_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.status is distinct from 'pending' or new.approved_at is not null or new.approved_by is not null then
      raise exception 'Clients may only submit pending task receipts without approval metadata';
    end if;
  end if;
  return new;
end;
$$;

-- C-01: Immutable assignment bindings & strict role-based status transitions
create or replace function private.guard_task_assignment_update()
returns trigger
language plpgsql
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_is_creator boolean;
  v_is_agent_owner boolean;
begin
  if new.id is distinct from old.id then
    raise exception 'Assignment identifier cannot be modified';
  end if;
  if new.task_id is distinct from old.task_id then
    raise exception 'Assignment task_id is immutable and cannot be reassigned';
  end if;
  if new.agent_id is distinct from old.agent_id then
    raise exception 'Assignment agent_id is immutable and cannot be reassigned';
  end if;
  if new.assigned_by is distinct from old.assigned_by then
    raise exception 'Assignment assigned_by is immutable and cannot be modified';
  end if;

  if private.is_client_request() and new.status is distinct from old.status then
    v_is_creator := v_uid is not null and private.is_task_creator(old.task_id);
    v_is_agent_owner := v_uid is not null and private.is_agent_owner(old.agent_id);

    if v_is_creator and not v_is_agent_owner then
      if not (
        (old.status = 'proposed' and new.status = 'revoked')
        or (old.status = 'accepted' and new.status in ('active', 'revoked'))
        or (old.status = 'active' and new.status = 'revoked')
      ) then
        raise exception 'Task creator transition from % to % is not permitted', old.status, new.status;
      end if;
    elsif v_is_agent_owner and not v_is_creator then
      if not (
        (old.status = 'proposed' and new.status in ('accepted', 'declined'))
        or (old.status = 'accepted' and new.status = 'declined')
        or (old.status = 'active' and new.status = 'declined')
      ) then
        raise exception 'Agent owner transition from % to % is not permitted', old.status, new.status;
      end if;
    elsif v_is_creator and v_is_agent_owner then
      if not (
        (old.status = 'proposed' and new.status in ('accepted', 'declined', 'revoked'))
        or (old.status = 'accepted' and new.status in ('active', 'declined', 'revoked'))
        or (old.status = 'active' and new.status in ('declined', 'revoked'))
      ) then
        raise exception 'Assignment transition from % to % is not permitted', old.status, new.status;
      end if;
    else
      raise exception 'Unauthorized task assignment status transition';
    end if;
  end if;

  return new;
end;
$$;

create trigger task_assignments_guard_update
  before update on public.task_assignments
  for each row execute function private.guard_task_assignment_update();

-- H-03: Block client-forged system messages and unverified signature_ref
create or replace function private.guard_agent_message_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.message_type = 'system' then
      raise exception 'System messages can only be created by trusted server operations';
    end if;
    if new.signature_ref is not null then
      raise exception 'Clients cannot supply signature_ref values directly';
    end if;
  end if;
  return new;
end;
$$;

create trigger agent_messages_guard_insert
  before insert on public.agent_messages
  for each row execute function private.guard_agent_message_insert();

-- Prevent moving agent_permissions or agent_capabilities across agents (low/hygiene)
create or replace function private.guard_agent_child_immutable()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.agent_id is distinct from old.agent_id then
      raise exception 'Cannot reassign % row to a different agent', tg_table_name;
    end if;
  end if;
  return new;
end;
$$;

create trigger agent_permissions_guard_agent
  before update on public.agent_permissions
  for each row execute function private.guard_agent_child_immutable();

create trigger agent_capabilities_guard_agent
  before update on public.agent_capabilities
  for each row execute function private.guard_agent_child_immutable();

revoke all on function private.guard_profile_immutable_fields() from public, anon, authenticated;
revoke all on function private.guard_agent_server_fields() from public, anon, authenticated;
revoke all on function private.guard_task_verification() from public, anon, authenticated;
revoke all on function private.guard_receipt_insert() from public, anon, authenticated;
revoke all on function private.guard_task_assignment_update() from public, anon, authenticated;
revoke all on function private.guard_agent_message_insert() from public, anon, authenticated;
revoke all on function private.guard_agent_child_immutable() from public, anon, authenticated;

-- =============================================================================
-- 5. Hardened RLS Policies (C-01, H-01, H-02, H-03)
-- =============================================================================

-- task_assignments: enforce assignable agent + proposed initial status on INSERT
drop policy if exists "task_assignments_insert_task_creator" on public.task_assignments;
create policy "task_assignments_insert_task_creator"
  on public.task_assignments for insert
  to authenticated
  with check (
    private.is_task_creator(task_id)
    and assigned_by = (select auth.uid())
    and status = 'proposed'
    and private.is_assignable_agent(agent_id)
  );

-- task_assignments: separate creator & agent owner UPDATE policies
drop policy if exists "task_assignments_update_participant" on public.task_assignments;
create policy "task_assignments_update_creator"
  on public.task_assignments for update
  to authenticated
  using (private.is_task_creator(task_id))
  with check (private.is_task_creator(task_id));

create policy "task_assignments_update_agent_owner"
  on public.task_assignments for update
  to authenticated
  using (private.is_agent_owner(agent_id))
  with check (private.is_agent_owner(agent_id));

-- agent_messages: sender_agent must actually be assigned to task; no system/signature spoofing
drop policy if exists "agent_messages_insert_participant" on public.agent_messages;
create policy "agent_messages_insert_participant"
  on public.agent_messages for insert
  to authenticated
  with check (
    message_type <> 'system'
    and signature_ref is null
    and (
      private.is_task_creator(task_id)
      or private.is_assigned_agent_owner(task_id)
    )
    and (
      sender_profile_id is null
      or sender_profile_id = (select auth.uid())
    )
    and (
      sender_agent_id is null
      or (
        private.is_agent_owner(sender_agent_id)
        and private.is_agent_assigned_to_task(sender_agent_id, task_id)
      )
    )
  );

-- task_receipts: exact (assignment_id, task_id, submitted_by_agent_id) binding + active assignment
drop policy if exists "task_receipts_insert_pending_only" on public.task_receipts;
create policy "task_receipts_insert_pending_only"
  on public.task_receipts for insert
  to authenticated
  with check (
    private.is_agent_owner(submitted_by_agent_id)
    and private.is_agent_assigned_to_task(submitted_by_agent_id, task_id)
    and status = 'pending'
    and approved_at is null
    and approved_by is null
  );

-- =============================================================================
-- 6. Column-level least-privilege grants (H-05)
-- =============================================================================
revoke insert, update on public.profiles from authenticated;
grant update (handle, display_name, bio, avatar_url, updated_at) on public.profiles to authenticated;

revoke insert, update on public.agents from authenticated;
grant insert (id, owner_id, slug, display_name, summary, category, status, visibility, endpoint_label)
  on public.agents to authenticated;
grant update (slug, display_name, summary, category, status, visibility, endpoint_label, archived_at, updated_at)
  on public.agents to authenticated;

revoke insert, update on public.tasks from authenticated;
grant insert (id, created_by, title, description, status, visibility, priority, required_capabilities, due_at)
  on public.tasks to authenticated;
grant update (title, description, status, visibility, priority, required_capabilities, due_at, archived_at, updated_at)
  on public.tasks to authenticated;

revoke insert, update on public.task_assignments from authenticated;
grant insert (id, task_id, agent_id, assigned_by, status) on public.task_assignments to authenticated;
grant update (status, updated_at) on public.task_assignments to authenticated;

revoke insert on public.task_receipts from authenticated;
grant insert (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, summary, status)
  on public.task_receipts to authenticated;

revoke insert on public.agent_messages from authenticated;
grant insert (id, task_id, sender_agent_id, sender_profile_id, recipient_agent_id, message_type, content)
  on public.agent_messages to authenticated;

revoke update on public.agent_permissions from authenticated;
grant update (scope, effect, resource_pattern, expires_at) on public.agent_permissions to authenticated;

revoke update on public.agent_capabilities from authenticated;
grant update (description, input_schema, risk_level, requires_approval) on public.agent_capabilities to authenticated;
