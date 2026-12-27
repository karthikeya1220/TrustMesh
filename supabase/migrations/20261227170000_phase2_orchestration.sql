-- =============================================================================
-- TRUSTMESH Phase 2.4 — Agent Discovery & Task Orchestration
-- Forward-only migration; previous ten migrations remain untouched.
--
-- Adds:
--   1. public.task_assignments.role ('scout' | 'analyst' | 'auditor')
--   2. public.tasks.constraints (jsonb object) and public.tasks.result (jsonb)
--   3. public.assign_orchestration_agents(): service_role-only atomic RPC that
--      locks task FOR UPDATE and selected agents FOR SHARE (sorted UUID order),
--      creates all three role assignments, sets task status = 'assigned', and
--      records 'task.agents_assigned' audit evidence in one transaction.
-- =============================================================================

alter table public.task_assignments
  add column if not exists role text;

alter table public.task_assignments
  add constraint task_assignments_role_check
    check (role is null or role in ('scout', 'analyst', 'auditor'));

alter table public.tasks
  add column if not exists constraints jsonb not null default '{}'::jsonb,
  add column if not exists result jsonb;

alter table public.tasks
  add constraint tasks_constraints_object
    check (jsonb_typeof(constraints) = 'object');

-- Client UPDATE grants on public.tasks intentionally do NOT include `result`;
-- only server-only coordinator writes consolidated orchestration results.

create or replace function public.assign_orchestration_agents(
  p_actor_profile_id uuid,
  p_task_id uuid,
  p_scout_agent_id uuid,
  p_analyst_agent_id uuid,
  p_auditor_agent_id uuid,
  p_request_id text default null
)
returns table (
  assigned_task_id uuid,
  assigned_status public.task_status
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_task_owner uuid;
  v_task_status public.task_status;
  v_task_archived timestamptz;
  v_sorted_ids uuid[];
  v_agent_id uuid;
  v_agent_owner uuid;
  v_agent_status public.agent_status;
  v_agent_visibility public.agent_visibility;
  v_agent_archived timestamptz;
begin
  if private.is_client_request() then
    raise exception 'assign_orchestration_agents is restricted to trusted server operations'
      using errcode = '42501';
  end if;

  if p_request_id is not null and p_request_id !~ '^[A-Za-z0-9._:-]{1,64}$' then
    raise exception 'INVALID_REQUEST_ID' using errcode = '22023';
  end if;

  if p_scout_agent_id = p_analyst_agent_id
     or p_scout_agent_id = p_auditor_agent_id
     or p_analyst_agent_id = p_auditor_agent_id then
    raise exception 'DUPLICATE_ROLE_AGENT' using errcode = '22023';
  end if;

  -- Lock order: task first, then agents in ascending UUID order (deadlock-free)
  select t.created_by, t.status, t.archived_at
    into v_task_owner, v_task_status, v_task_archived
  from public.tasks t
  where t.id = p_task_id
  for update;

  if not found then
    raise exception 'TASK_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_task_owner is distinct from p_actor_profile_id then
    raise exception 'TASK_UNAUTHORIZED' using errcode = '42501';
  end if;

  if v_task_archived is not null or v_task_status = 'cancelled' then
    raise exception 'TASK_CANCELLED' using errcode = 'P0001';
  end if;

  if v_task_status is distinct from 'open' then
    raise exception 'TASK_NOT_OPEN' using errcode = 'P0001';
  end if;

  select array_agg(id order by id)
    into v_sorted_ids
  from unnest(array[p_scout_agent_id, p_analyst_agent_id, p_auditor_agent_id]) as id;

  foreach v_agent_id in array v_sorted_ids loop
    select a.owner_id, a.status, a.visibility, a.archived_at
      into v_agent_owner, v_agent_status, v_agent_visibility, v_agent_archived
    from public.agents a
    where a.id = v_agent_id
    for share;

    if not found or v_agent_archived is not null or v_agent_status is distinct from 'active' then
      raise exception 'AGENT_NOT_ELIGIBLE' using errcode = 'P0001';
    end if;

    if v_agent_owner is distinct from p_actor_profile_id
       and v_agent_visibility is distinct from 'public' then
      raise exception 'AGENT_NOT_AUTHORIZED' using errcode = '42501';
    end if;
  end loop;

  insert into public.task_assignments (task_id, agent_id, assigned_by, status, role)
  values
    (p_task_id, p_scout_agent_id, p_actor_profile_id, 'active', 'scout'),
    (p_task_id, p_analyst_agent_id, p_actor_profile_id, 'active', 'analyst'),
    (p_task_id, p_auditor_agent_id, p_actor_profile_id, 'active', 'auditor');

  update public.tasks
    set status = 'assigned',
        updated_at = now()
  where id = p_task_id;

  insert into public.audit_events (
    actor_profile_id,
    actor_agent_id,
    action,
    resource_type,
    resource_id,
    outcome,
    request_id,
    metadata
  ) values (
    p_actor_profile_id,
    null,
    'task.agents_assigned',
    'tasks',
    p_task_id,
    'allowed',
    p_request_id,
    jsonb_build_object(
      'scout_agent_id', p_scout_agent_id,
      'analyst_agent_id', p_analyst_agent_id,
      'auditor_agent_id', p_auditor_agent_id
    )
  );

  return query select p_task_id, 'assigned'::public.task_status;
end;
$$;

revoke all on function public.assign_orchestration_agents(
  uuid, uuid, uuid, uuid, uuid, text
) from public, anon, authenticated;

grant execute on function public.assign_orchestration_agents(
  uuid, uuid, uuid, uuid, uuid, text
) to service_role;
