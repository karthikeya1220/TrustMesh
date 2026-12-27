-- =============================================================================
-- TRUSTMESH Phase 2.2.1 — Atomic Key Registration & Challenge RPC (P22-01, P22-04)
-- Forward-only migration; previous seven migrations remain untouched.
--
-- Remediates:
--   P22-01: Atomically validates agent/owner/lifecycle, allocates key_version
--           via existing atomic counter trigger, inserts pending agent_keys,
--           inserts SHA-256 key_challenges hash, and writes key.registered
--           audit event in a single PostgreSQL transaction. Any failure rolls
--           back all writes including agent_key_counters.
--   P22-04: Moves key.registered audit event inside the atomic transaction.
-- =============================================================================

create or replace function public.register_agent_key_with_challenge(
  p_actor_profile_id uuid,
  p_agent_id uuid,
  p_key_id text,
  p_algorithm public.key_algorithm,
  p_public_key_pem text,
  p_key_fingerprint text,
  p_expires_at timestamptz,
  p_challenge_hash text,
  p_challenge_expires_at timestamptz,
  p_request_id text default null
)
returns table (
  registered_id uuid,
  registered_key_id text,
  registered_key_version integer,
  registered_algorithm public.key_algorithm,
  registered_key_fingerprint text,
  registered_status public.key_status,
  registered_expires_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_agent_owner uuid;
  v_agent_status public.agent_status;
  v_agent_archived timestamptz;
  v_key_row public.agent_keys%rowtype;
  v_now timestamptz := now();
  v_safe_request_id text;
  v_fingerprint_short text;
begin
  -- Defense in depth: reject client context even if invoked unexpectedly
  if private.is_client_request() then
    raise exception 'register_agent_key_with_challenge is restricted to trusted server operations'
      using errcode = '42501';
  end if;

  -- Lock order consistent with activate_agent_key_from_challenge: agent FOR SHARE first
  select a.owner_id, a.status, a.archived_at
    into v_agent_owner, v_agent_status, v_agent_archived
  from public.agents a
  where a.id = p_agent_id
  for share;

  if not found or v_agent_owner is distinct from p_actor_profile_id then
    raise exception 'KEY_REGISTRATION_UNAUTHORIZED' using errcode = '42501';
  end if;

  if v_agent_archived is not null or v_agent_status = 'revoked' then
    raise exception 'AGENT_INACTIVE' using errcode = 'P0001';
  end if;

  if p_expires_at is not null and p_expires_at <= v_now then
    raise exception 'INVALID_EXPIRATION' using errcode = '22023';
  end if;

  if p_challenge_expires_at is null or p_challenge_expires_at <= v_now then
    raise exception 'INVALID_CHALLENGE_EXPIRATION' using errcode = '22023';
  end if;

  if p_request_id is not null and p_request_id !~ '^[A-Za-z0-9._:-]{1,64}$' then
    raise exception 'INVALID_REQUEST_ID' using errcode = '22023';
  end if;
  v_safe_request_id := p_request_id;

  -- Inserts pending key; private.assign_agent_key_version() atomically allocates
  -- key_version from public.agent_key_counters and forces pending/null lifecycle fields.
  insert into public.agent_keys (
    agent_id,
    key_id,
    algorithm,
    public_key_pem,
    key_fingerprint,
    expires_at
  ) values (
    p_agent_id,
    p_key_id,
    p_algorithm,
    p_public_key_pem,
    p_key_fingerprint,
    p_expires_at
  )
  returning * into v_key_row;

  -- Stores SHA-256 hash ONLY (never raw challenge secrets).
  -- Any failure here rolls back agent_keys and agent_key_counters atomically.
  insert into public.key_challenges (
    agent_key_id,
    challenge_hash,
    expires_at
  ) values (
    v_key_row.id,
    p_challenge_hash,
    p_challenge_expires_at
  );

  v_fingerprint_short :=
    substring(v_key_row.key_fingerprint from 1 for 8) || ':' ||
    substring(v_key_row.key_fingerprint from 9 for 8) || ':' ||
    substring(v_key_row.key_fingerprint from 57 for 8);

  -- Atomic key.registered audit event (rolls back if key/challenge fails)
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
    'key.registered',
    'agent_keys',
    v_key_row.id,
    'allowed',
    v_safe_request_id,
    jsonb_build_object(
      'key_id', v_key_row.key_id,
      'key_version', v_key_row.key_version,
      'algorithm', v_key_row.algorithm,
      'fingerprint_short', v_fingerprint_short
    )
  );

  return query
    select
      v_key_row.id,
      v_key_row.key_id,
      v_key_row.key_version,
      v_key_row.algorithm,
      v_key_row.key_fingerprint,
      v_key_row.status,
      v_key_row.expires_at;
end;
$$;

revoke all on function public.register_agent_key_with_challenge(
  uuid, uuid, text, public.key_algorithm, text, text, timestamptz, text, timestamptz, text
) from public, anon, authenticated;

grant execute on function public.register_agent_key_with_challenge(
  uuid, uuid, text, public.key_algorithm, text, text, timestamptz, text, timestamptz, text
) to service_role;
