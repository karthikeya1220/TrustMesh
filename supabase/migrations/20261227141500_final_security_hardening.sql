-- =============================================================================
-- TRUSTMESH Phase 1.6.4 — Final Security Hardening (V-01, V-02, V-03)
-- Forward-only migration; previous four migrations remain untouched.
-- =============================================================================

-- =============================================================================
-- 1. V-01 — Correct private schema permissions for service_role & anon
-- =============================================================================
-- SECURITY INVOKER guard triggers fire as service_role when privileged server
-- operations update public.profiles, public.agents, public.tasks,
-- public.agent_messages, public.agent_permissions, or public.agent_capabilities.
-- Grant ONLY the minimal USAGE + single-function EXECUTE required by those triggers.
grant usage on schema private to service_role;
grant execute on function private.is_client_request() to service_role;

-- anon holds zero write privileges on guarded tables and does not need
-- private.is_client_request() or USAGE on schema private.
revoke execute on function private.is_client_request() from anon;

-- =============================================================================
-- 2. V-02 — Close task_assignments INSERT race with consistent FOR SHARE locks
-- =============================================================================
-- Lock ordering matches private.guard_task_assignment_update():
--   1. public.tasks   (FOR SHARE)
--   2. public.agents  (FOR SHARE)
-- Consistent ordering prevents AB-BA deadlocks across concurrent transactions.
create or replace function private.guard_task_assignment_insert()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_task_status public.task_status;
  v_task_archived timestamptz;
  v_task_creator uuid;
  v_agent_status public.agent_status;
  v_agent_visibility public.agent_visibility;
  v_agent_archived timestamptz;
  v_agent_owner uuid;
begin
  if private.is_client_request() then
    if v_uid is null then
      raise exception 'Authenticated user required to create task assignment'
        using errcode = '42501';
    end if;

    if new.status is distinct from 'proposed' then
      raise exception 'New client task assignments must begin with status proposed'
        using errcode = '42501';
    end if;

    if new.assigned_by is distinct from v_uid then
      raise exception 'Assignment assigned_by must match authenticated user'
        using errcode = '42501';
    end if;

    -- Lock order step 1: task row
    select t.status, t.archived_at, t.created_by
      into v_task_status, v_task_archived, v_task_creator
    from public.tasks t
    where t.id = new.task_id
    for share;

    if not found then
      raise exception 'Assignment rejected: task is not eligible'
        using errcode = '42501';
    end if;

    if v_task_creator is distinct from v_uid then
      raise exception 'Assignment rejected: caller is not the task creator'
        using errcode = '42501';
    end if;

    if v_task_archived is not null or v_task_status not in ('draft', 'open', 'assigned', 'in_progress') then
      raise exception 'Assignment rejected: task is not eligible'
        using errcode = '42501';
    end if;

    -- Lock order step 2: agent row
    select a.status, a.visibility, a.archived_at, a.owner_id
      into v_agent_status, v_agent_visibility, v_agent_archived, v_agent_owner
    from public.agents a
    where a.id = new.agent_id
    for share;

    if not found then
      raise exception 'Assignment rejected: agent is not eligible'
        using errcode = '42501';
    end if;

    if v_agent_archived is not null or v_agent_status = 'revoked' then
      raise exception 'Assignment rejected: agent is not eligible'
        using errcode = '42501';
    end if;

    if v_agent_owner is distinct from v_uid
       and not (v_agent_visibility = 'public' and v_agent_status = 'active') then
      raise exception 'Assignment rejected: agent is not eligible'
        using errcode = '42501';
    end if;
  end if;

  return new;
end;
$$;

revoke all on function private.guard_task_assignment_insert() from public, anon, authenticated;

create trigger task_assignments_guard_insert
  before insert on public.task_assignments
  for each row execute function private.guard_task_assignment_insert();

-- =============================================================================
-- 3. V-03 — Protect lifecycle fields on INSERT for permissions & capabilities
-- =============================================================================
revoke insert on public.agent_permissions from authenticated;
grant insert (id, agent_id, scope, effect, resource_pattern, granted_by, expires_at)
  on public.agent_permissions to authenticated;

revoke insert on public.agent_capabilities from authenticated;
grant insert (id, agent_id, capability_key, description, input_schema, risk_level, requires_approval)
  on public.agent_capabilities to authenticated;

create or replace function private.guard_permission_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.revoked_at is not null or new.revoked_by is not null then
      raise exception 'New client permissions must not include revocation metadata';
    end if;
  else
    -- Enforce timestamp/actor consistency even for trusted server inserts
    if (new.revoked_at is null) is distinct from (new.revoked_by is null) then
      raise exception 'Permission revoked_at and revoked_by must both be set or both be NULL';
    end if;
  end if;
  return new;
end;
$$;

create or replace function private.guard_capability_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    if new.archived_at is not null or new.archived_by is not null then
      raise exception 'New client capabilities must not include archival metadata';
    end if;
  else
    -- Enforce timestamp/actor consistency even for trusted server inserts
    if (new.archived_at is null) is distinct from (new.archived_by is null) then
      raise exception 'Capability archived_at and archived_by must both be set or both be NULL';
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_permission_insert() from public, anon, authenticated;
revoke all on function private.guard_capability_insert() from public, anon, authenticated;

create trigger agent_permissions_guard_insert
  before insert on public.agent_permissions
  for each row execute function private.guard_permission_insert();

create trigger agent_capabilities_guard_insert
  before insert on public.agent_capabilities
  for each row execute function private.guard_capability_insert();
