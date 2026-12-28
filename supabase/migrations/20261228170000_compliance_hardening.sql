-- =============================================================================
-- TRUSTMESH Final Hackathon Compliance Hardening
-- Forward-only migration; previous twelve migrations remain untouched.
--
-- Hardens public.award_verified_reputation():
--   1. Verifies actor is the task creator (REVIEWER_NOT_TASK_OWNER) so unrelated
--      non-owner accounts cannot award or penalize reputation.
--   2. Verifies the agent has an active or completed assignment on the task
--      (AGENT_NOT_ASSIGNED_TO_TASK).
--   3. Prevents cross-outcome duplicate scoring for the same (agent_id, receipt_id)
--      (e.g. scoring both receipt_approved and security_penalty) with
--      RECEIPT_ALREADY_SCORED (23505), while preserving the existing
--      reputation_events_idempotent_source_idx unique index.
-- =============================================================================

create or replace function public.award_verified_reputation(
  p_actor_profile_id uuid,
  p_agent_id uuid,
  p_receipt_id uuid,
  p_outcome text,
  p_reason text,
  p_request_id text default null
)
returns table (
  reputation_event_id uuid,
  new_trust_score numeric(5, 2),
  verified_successes integer,
  verified_failures integer
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_agent_owner uuid;
  v_receipt_task_id uuid;
  v_receipt_agent_id uuid;
  v_receipt_status public.receipt_status;
  v_receipt_approved_by uuid;
  v_task_creator uuid;
  v_assignment_status public.assignment_status;
  v_source_type public.reputation_source;
  v_prev_score numeric(5, 2);
  v_successes integer;
  v_failures integer;
  v_new_score numeric(5, 2);
  v_delta numeric(6, 2);
  v_event_id uuid;
begin
  if private.is_client_request() then
    raise exception 'award_verified_reputation is restricted to trusted server operations'
      using errcode = '42501';
  end if;

  if p_request_id is not null and p_request_id !~ '^[A-Za-z0-9._:-]{1,64}$' then
    raise exception 'INVALID_REQUEST_ID' using errcode = '22023';
  end if;

  if p_outcome not in ('success', 'failure') then
    raise exception 'INVALID_REPUTATION_OUTCOME' using errcode = '22023';
  end if;

  -- Lock order: agent FOR UPDATE, then receipt FOR SHARE, then task FOR SHARE
  select a.owner_id, a.trust_score
    into v_agent_owner, v_prev_score
  from public.agents a
  where a.id = p_agent_id
  for update;

  if not found then
    raise exception 'AGENT_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_agent_owner is not distinct from p_actor_profile_id then
    raise exception 'SELF_VERIFICATION_FORBIDDEN' using errcode = '42501';
  end if;

  select r.task_id, r.submitted_by_agent_id, r.status, r.approved_by
    into v_receipt_task_id, v_receipt_agent_id, v_receipt_status, v_receipt_approved_by
  from public.task_receipts r
  where r.id = p_receipt_id
  for share;

  if not found then
    raise exception 'RECEIPT_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_receipt_agent_id is distinct from p_agent_id then
    raise exception 'RECEIPT_AGENT_MISMATCH' using errcode = '22023';
  end if;

  -- Reviewer must be the task creator (prevents unrelated accounts from scoring)
  select t.created_by
    into v_task_creator
  from public.tasks t
  where t.id = v_receipt_task_id
  for share;

  if not found or v_task_creator is distinct from p_actor_profile_id then
    raise exception 'REVIEWER_NOT_TASK_OWNER' using errcode = '42501';
  end if;

  -- Agent must have an active or completed assignment on the task
  select ta.status
    into v_assignment_status
  from public.task_assignments ta
  where ta.task_id = v_receipt_task_id
    and ta.agent_id = p_agent_id
    and ta.status in ('active', 'completed');

  if not found then
    raise exception 'AGENT_NOT_ASSIGNED_TO_TASK' using errcode = 'P0001';
  end if;

  if p_outcome = 'success' then
    if v_receipt_status is distinct from 'approved'
       or v_receipt_approved_by is null
       or v_receipt_approved_by is not distinct from v_agent_owner
       or v_receipt_approved_by is distinct from p_actor_profile_id then
      raise exception 'RECEIPT_NOT_APPROVED' using errcode = 'P0001';
    end if;
    v_source_type := 'receipt_approved';
  else
    if v_receipt_status not in ('rejected', 'disputed') then
      raise exception 'RECEIPT_NOT_FAILED' using errcode = 'P0001';
    end if;
    v_source_type := 'security_penalty';
  end if;

  -- Prevent cross-outcome duplicate scoring for the same (agent_id, receipt_id)
  if exists (
    select 1
    from public.reputation_events re
    where re.agent_id = p_agent_id
      and re.source_id = p_receipt_id
      and re.source_type in ('receipt_approved', 'security_penalty')
      and re.source_type is distinct from v_source_type
  ) then
    raise exception 'RECEIPT_ALREADY_SCORED' using errcode = '23505';
  end if;

  -- Count existing verified outcomes for this agent (prior = 50, weight = 5)
  select
    count(*) filter (where source_type = 'receipt_approved')::integer,
    count(*) filter (where source_type = 'security_penalty')::integer
  into v_successes, v_failures
  from public.reputation_events
  where agent_id = p_agent_id;

  if p_outcome = 'success' then
    v_successes := v_successes + 1;
  else
    v_failures := v_failures + 1;
  end if;

  v_new_score := round(((50.0 * 5.0) + (v_successes * 100.0)) / (5.0 + v_successes + v_failures), 2);
  v_delta := round(v_new_score - v_prev_score, 2);

  insert into public.reputation_events (
    agent_id,
    source_type,
    source_id,
    delta,
    score_after,
    reason
  ) values (
    p_agent_id,
    v_source_type,
    p_receipt_id,
    v_delta,
    v_new_score,
    left(p_reason, 500)
  )
  returning id into v_event_id;

  update public.agents
    set trust_score = v_new_score,
        updated_at = now()
  where id = p_agent_id;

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
    p_agent_id,
    case when p_outcome = 'success' then 'reputation.awarded' else 'reputation.penalty' end,
    'reputation_events',
    v_event_id,
    'allowed',
    p_request_id,
    jsonb_build_object(
      'task_id', v_receipt_task_id,
      'receipt_id', p_receipt_id,
      'source_type', v_source_type,
      'delta', v_delta,
      'score_after', v_new_score,
      'sample_size', v_successes + v_failures
    )
  );

  return query
    select v_event_id, v_new_score, v_successes, v_failures;
end;
$$;

revoke all on function public.award_verified_reputation(
  uuid, uuid, uuid, text, text, text
) from public, anon, authenticated;

grant execute on function public.award_verified_reputation(
  uuid, uuid, uuid, text, text, text
) to service_role;
