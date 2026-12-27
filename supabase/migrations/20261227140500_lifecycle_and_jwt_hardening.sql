-- =============================================================================
-- TRUSTMESH Phase 1.6.2 — Lifecycle & Modern JWT Claim Hardening
-- Remediates: NEW-01, NEW-02 (A/B/C/D), NEW-03
-- Forward-only migration; previous migrations remain untouched.
-- =============================================================================

-- =============================================================================
-- 1. NEW-01 — Fail-closed client request detection (modern + legacy JWT claims)
-- =============================================================================
create or replace function private.is_client_request()
returns boolean
language plpgsql
stable
set search_path = ''
as $$
declare
  v_raw_claims text;
  v_legacy_role text;
  v_claims jsonb;
  v_json_role text;
begin
  -- Direct database role check takes priority
  if current_user in ('authenticated', 'anon') then
    return true;
  end if;

  v_legacy_role := nullif(btrim(coalesce(current_setting('request.jwt.claim.role', true), '')), '');
  v_raw_claims := nullif(btrim(coalesce(current_setting('request.jwt.claims', true), '')), '');

  -- Legacy PostgREST setting claiming client role
  if v_legacy_role in ('authenticated', 'anon') then
    return true;
  end if;

  -- Modern PostgREST v12+ JSON claims setting
  if v_raw_claims is not null then
    begin
      v_claims := v_raw_claims::jsonb;
    exception when others then
      -- Malformed JSON claims: fail closed (treat as client context)
      return true;
    end;

    if jsonb_typeof(v_claims) <> 'object' then
      -- Non-object JSON claims: fail closed
      return true;
    end if;

    v_json_role := nullif(btrim(coalesce(v_claims ->> 'role', '')), '');

    if v_json_role in ('authenticated', 'anon') then
      return true;
    end if;

    if v_json_role is null then
      -- Claims object present with missing/empty role: fail closed
      return true;
    end if;

    if v_json_role = 'service_role' then
      -- Reject conflicting legacy setting; otherwise trusted server context
      if v_legacy_role is not null and v_legacy_role <> 'service_role' then
        return true;
      end if;
      return false;
    end if;

    -- Unknown role claim: fail closed
    return true;
  end if;

  -- Legacy-only setting without JSON claims
  if v_legacy_role is not null then
    if v_legacy_role = 'service_role' then
      return false;
    end if;
    -- Unknown legacy role: fail closed
    return true;
  end if;

  -- Neither JWT setting present: allow only trusted privileged DB roles
  if current_user in ('postgres', 'service_role')
     or exists (
       select 1
       from pg_catalog.pg_roles r
       where r.rolname = current_user
         and (r.rolsuper or r.rolbypassrls)
     ) then
    return false;
  end if;

  return true;
end;
$$;

revoke all on function private.is_client_request() from public;
grant execute on function private.is_client_request() to anon, authenticated;

-- =============================================================================
-- 2. NEW-02 — Lifecycle eligibility helpers (safe search_path, auth.uid() guard)
-- =============================================================================

-- Task must be active (not archived, cancelled, verified, submitted, or disputed) to accept new assignments
create or replace function private.is_task_assignable(p_task_id uuid)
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
        and t.archived_at is null
        and t.status in ('draft', 'open', 'assigned', 'in_progress')
    );
$$;

-- Tighten agent_assigned_to_task (for messaging) so revoked/archived agents cannot act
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
      join public.agents a on a.id = ta.agent_id
      where ta.agent_id = p_agent_id
        and ta.task_id = p_task_id
        and ta.status in ('proposed', 'accepted', 'active')
        and a.archived_at is null
        and a.status <> 'revoked'
    );
$$;

-- Receipt submission requires an ACTIVE assignment on an eligible task with a non-revoked, non-archived agent
create or replace function private.is_agent_actively_assigned(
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
      join public.agents a on a.id = ta.agent_id
      join public.tasks t on t.id = ta.task_id
      where ta.agent_id = p_agent_id
        and ta.task_id = p_task_id
        and ta.status = 'active'
        and a.archived_at is null
        and a.status <> 'revoked'
        and t.archived_at is null
        and t.status not in ('cancelled', 'verified')
    );
$$;

-- Review requires an APPROVED receipt for an active/completed assignment and blocks self-reviews
create or replace function private.can_review_receipt(
  p_task_id uuid,
  p_receipt_id uuid,
  p_agent_id uuid
)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select auth.uid()) is not null
    and p_receipt_id is not null
    and exists (
      select 1
      from public.task_receipts r
      join public.task_assignments ta
        on ta.id = r.assignment_id
       and ta.task_id = r.task_id
       and ta.agent_id = r.submitted_by_agent_id
      join public.tasks t on t.id = r.task_id
      join public.agents a on a.id = r.submitted_by_agent_id
      where r.id = p_receipt_id
        and r.task_id = p_task_id
        and r.submitted_by_agent_id = p_agent_id
        and r.status = 'approved'
        and ta.status in ('active', 'completed')
        and t.created_by = (select auth.uid())
        and a.owner_id <> (select auth.uid())
    );
$$;

revoke all on function private.is_task_assignable(uuid) from public, anon;
revoke all on function private.is_agent_actively_assigned(uuid, uuid) from public, anon;
revoke all on function private.can_review_receipt(uuid, uuid, uuid) from public, anon;
grant execute on function private.is_task_assignable(uuid) to authenticated;
grant execute on function private.is_agent_actively_assigned(uuid, uuid) to authenticated;
grant execute on function private.can_review_receipt(uuid, uuid, uuid) to authenticated;

-- =============================================================================
-- 3. NEW-02D — Prevent client reversal of agent revocation & archival
-- =============================================================================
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
      -- Revoked agents cannot be reactivated by clients (server-only recovery)
      if old.status = 'revoked' and new.status is distinct from 'revoked' then
        raise exception 'Revoked agents cannot be reactivated by clients';
      end if;
      -- Archived agents cannot be unarchived or have archived_at altered by clients
      if old.archived_at is not null and new.archived_at is distinct from old.archived_at then
        raise exception 'Archived agents cannot be unarchived by clients';
      end if;
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_agent_server_fields() from public, anon, authenticated;

-- =============================================================================
-- 4. NEW-02A — Assignment & task lifecycle guards with row locks (race protection)
-- =============================================================================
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
      if old.archived_at is not null and new.archived_at is distinct from old.archived_at then
        raise exception 'Archived tasks cannot be unarchived by clients';
      end if;
      if old.status in ('verified', 'cancelled') and new.status is distinct from old.status then
        raise exception 'Terminal task status % cannot be changed by clients', old.status;
      end if;
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_task_verification() from public, anon, authenticated;

create or replace function private.guard_task_assignment_update()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_is_creator boolean;
  v_is_agent_owner boolean;
  v_task_status public.task_status;
  v_task_archived timestamptz;
  v_agent_status public.agent_status;
  v_agent_archived timestamptz;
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

    -- Acquire SHARE locks to serialize against concurrent task cancel/archive or agent revoke/archive
    select status, archived_at
      into v_task_status, v_task_archived
    from public.tasks
    where id = old.task_id
    for share;

    select status, archived_at
      into v_agent_status, v_agent_archived
    from public.agents
    where id = old.agent_id
    for share;

    if new.status in ('accepted', 'active') then
      if v_task_archived is not null or v_task_status in ('cancelled', 'verified') then
        raise exception 'Cannot accept or activate assignment on an inactive task';
      end if;
      if v_agent_archived is not null or v_agent_status = 'revoked' then
        raise exception 'Cannot accept or activate assignment for a revoked or archived agent';
      end if;
    end if;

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

revoke all on function private.guard_task_assignment_update() from public, anon, authenticated;

-- Update task_assignments INSERT policy to block cancelled, verified, and archived tasks
drop policy if exists "task_assignments_insert_task_creator" on public.task_assignments;
create policy "task_assignments_insert_task_creator"
  on public.task_assignments for insert
  to authenticated
  with check (
    private.is_task_creator(task_id)
    and assigned_by = (select auth.uid())
    and status = 'proposed'
    and private.is_task_assignable(task_id)
    and private.is_assignable_agent(agent_id)
  );

-- =============================================================================
-- 5. NEW-02B — Receipt lifecycle: active assignment only + duplicate prevention
-- =============================================================================
create or replace function private.guard_receipt_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_assignment_status public.assignment_status;
  v_agent_status public.agent_status;
  v_agent_archived timestamptz;
  v_task_status public.task_status;
  v_task_archived timestamptz;
begin
  if private.is_client_request() then
    if new.status is distinct from 'pending' or new.approved_at is not null or new.approved_by is not null then
      raise exception 'Clients may only submit pending task receipts without approval metadata';
    end if;

    -- Lock related rows to eliminate concurrent revoke/archive/cancel race windows
    select ta.status, a.status, a.archived_at, t.status, t.archived_at
      into v_assignment_status, v_agent_status, v_agent_archived, v_task_status, v_task_archived
    from public.task_assignments ta
    join public.agents a on a.id = ta.agent_id
    join public.tasks t on t.id = ta.task_id
    where ta.id = new.assignment_id
      and ta.task_id = new.task_id
      and ta.agent_id = new.submitted_by_agent_id
    for share of ta, a, t;

    if not found then
      raise exception 'Receipt does not match an eligible task assignment';
    end if;
    if v_assignment_status is distinct from 'active' then
      raise exception 'Receipts may only be submitted for active assignments';
    end if;
    if v_agent_archived is not null or v_agent_status = 'revoked' then
      raise exception 'Revoked or archived agents cannot submit receipts';
    end if;
    if v_task_archived is not null or v_task_status in ('cancelled', 'verified') then
      raise exception 'Cannot submit receipts for an inactive task';
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_receipt_insert() from public, anon, authenticated;

-- Prevent duplicate pending/approved receipts for the same assignment
create unique index if not exists task_receipts_one_active_per_assignment_idx
  on public.task_receipts (assignment_id)
  where status in ('pending', 'approved');

drop policy if exists "task_receipts_insert_pending_only" on public.task_receipts;
create policy "task_receipts_insert_pending_only"
  on public.task_receipts for insert
  to authenticated
  with check (
    private.is_agent_owner(submitted_by_agent_id)
    and private.is_agent_actively_assigned(submitted_by_agent_id, task_id)
    and status = 'pending'
    and approved_at is null
    and approved_by is null
  );

-- =============================================================================
-- 6. NEW-02C — Review integrity (receipt required, approved only, no self-review)
-- =============================================================================
alter table public.reviews
  alter column receipt_id set not null;

alter table public.reviews
  add constraint reviews_unique_reviewer_receipt
    unique (reviewer_id, receipt_id);

drop policy if exists "reviews_insert_task_creator" on public.reviews;
create policy "reviews_insert_task_creator"
  on public.reviews for insert
  to authenticated
  with check (
    reviewer_id = (select auth.uid())
    and private.can_review_receipt(task_id, receipt_id, agent_id)
  );

-- =============================================================================
-- 7. NEW-03 — Protect permission/capability history & fix recipient FK oracle
-- =============================================================================
alter table public.agent_permissions
  add column if not exists revoked_at timestamptz,
  add column if not exists revoked_by uuid references public.profiles (id) on delete restrict;

alter table public.agent_capabilities
  add column if not exists archived_at timestamptz,
  add column if not exists archived_by uuid references public.profiles (id) on delete restrict;

-- Disallow hard DELETE on permission & capability history; use revocation/archival instead
drop policy if exists "agent_permissions_delete_own" on public.agent_permissions;
drop policy if exists "agent_capabilities_delete_own" on public.agent_capabilities;
revoke delete on public.agent_permissions from authenticated;
revoke delete on public.agent_capabilities from authenticated;

create or replace function private.guard_permission_lifecycle()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.agent_id is distinct from old.agent_id then
      raise exception 'Cannot reassign agent_permissions row to a different agent';
    end if;
    if new.granted_by is distinct from old.granted_by then
      raise exception 'Permission granted_by is immutable';
    end if;
    if old.revoked_at is not null then
      raise exception 'Revoked permission records are immutable and cannot be modified or reactivated';
    end if;
    if new.revoked_at is not null then
      if new.revoked_by is distinct from (select auth.uid()) then
        raise exception 'Permission revoked_by must match authenticated actor';
      end if;
    elsif new.revoked_by is not null then
      raise exception 'Permission revoked_by requires revoked_at';
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.guard_capability_lifecycle()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.agent_id is distinct from old.agent_id then
      raise exception 'Cannot reassign agent_capabilities row to a different agent';
    end if;
    if new.capability_key is distinct from old.capability_key then
      raise exception 'Capability key is immutable';
    end if;
    if old.archived_at is not null then
      raise exception 'Archived capability records are immutable and cannot be modified or unarchived';
    end if;
    if new.archived_at is not null then
      if new.archived_by is distinct from (select auth.uid()) then
        raise exception 'Capability archived_by must match authenticated actor';
      end if;
    elsif new.archived_by is not null then
      raise exception 'Capability archived_by requires archived_at';
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists agent_permissions_guard_agent on public.agent_permissions;
create trigger agent_permissions_guard_lifecycle
  before update on public.agent_permissions
  for each row execute function private.guard_permission_lifecycle();

drop trigger if exists agent_capabilities_guard_agent on public.agent_capabilities;
create trigger agent_capabilities_guard_lifecycle
  before update on public.agent_capabilities
  for each row execute function private.guard_capability_lifecycle();

revoke all on function private.guard_permission_lifecycle() from public, anon, authenticated;
revoke all on function private.guard_capability_lifecycle() from public, anon, authenticated;

-- Update column-level grants to permit owner revocation/archival with attribution
revoke update on public.agent_permissions from authenticated;
grant update (scope, effect, resource_pattern, expires_at, revoked_at, revoked_by)
  on public.agent_permissions to authenticated;

revoke update on public.agent_capabilities from authenticated;
grant update (description, input_schema, risk_level, requires_approval, archived_at, archived_by)
  on public.agent_capabilities to authenticated;

-- Eliminate recipient_agent_id FK existence oracle on agent_messages:
-- require recipient_agent_id (if provided) to be actively assigned to the task.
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
    and (
      recipient_agent_id is null
      or private.is_agent_assigned_to_task(recipient_agent_id, task_id)
    )
  );
