-- =============================================================================
-- TRUSTMESH Phase 2.5 — Evidence-Backed Reputation & Idempotency
-- Forward-only migration; previous eleven migrations remain untouched.
--
-- Adds:
--   1. Unique idempotency index on public.reputation_events preventing duplicate
--      awards for the same (agent_id, source_type, source_id).
--   2. public.award_verified_reputation(): service_role-only atomic RPC using
--      deterministic Bayesian smoothing (prior=50, weight=5). Only accepts
--      independently verified task_receipts (approved/rejected/disputed) where
--      the verifier is NOT the agent's owner. Never callable by clients.
-- =============================================================================

create unique index if not exists reputation_events_idempotent_source_idx
  on public.reputation_events (agent_id, source_type, source_id)
  where source_id is not null;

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

  -- Lock order: agent FOR UPDATE, then receipt FOR SHARE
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

  if p_outcome = 'success' then
    if v_receipt_status is distinct from 'approved'
       or v_receipt_approved_by is null
       or v_receipt_approved_by is not distinct from v_agent_owner then
      raise exception 'RECEIPT_NOT_APPROVED' using errcode = 'P0001';
    end if;
    v_source_type := 'receipt_approved';
  else
    if v_receipt_status not in ('rejected', 'disputed') then
      raise exception 'RECEIPT_NOT_FAILED' using errcode = 'P0001';
    end if;
    v_source_type := 'security_penalty';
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
