-- =============================================================================
-- TRUSTMESH Phase 2.3 — Authenticated Agent Messaging & Replay Protection
-- Forward-only migration; previous nine migrations remain untouched.
--
-- Adds:
--   1. public.agent_message_nonces: server-only append-only replay ledger
--      enforcing per-agent global nonce uniqueness across tasks/message types.
--   2. public.submit_signed_agent_message(): service_role-only atomic RPC that
--      re-validates agent, task, assignment, recipient, signing key, and
--      message_type under row locks, then inserts agent_messages,
--      agent_message_nonces, and audit_events ('message.accepted') in a single
--      PostgreSQL transaction. Any failure (including concurrent duplicate
--      nonce) rolls back all three writes atomically.
-- =============================================================================

create table public.agent_message_nonces (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.agents (id) on delete restrict,
  key_id text not null,
  key_version integer not null,
  task_id uuid not null references public.tasks (id) on delete restrict,
  nonce text not null,
  envelope_timestamp timestamptz not null,
  payload_hash text not null,
  message_id uuid not null references public.agent_messages (id) on delete restrict,
  created_at timestamptz not null default now(),
  constraint agent_message_nonces_unique unique (agent_id, nonce),
  constraint agent_message_nonces_key_fkey
    foreign key (key_id, key_version, agent_id)
    references public.agent_keys (key_id, key_version, agent_id)
    on delete restrict,
  constraint agent_message_nonces_nonce_format check (
    nonce ~ '^[A-Za-z0-9_-]{22,43}$'
  ),
  constraint agent_message_nonces_payload_hash_hex check (
    payload_hash ~ '^[a-f0-9]{64}$'
  )
);

create index agent_message_nonces_task_idx
  on public.agent_message_nonces (task_id, created_at desc);

revoke all on table public.agent_message_nonces from public, anon, authenticated;
alter table public.agent_message_nonces enable row level security;
-- Intentionally zero client policies (deny-all defense in depth).

create or replace function private.prevent_agent_message_nonce_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'agent_message_nonces records are append-only and cannot be modified or deleted';
end;
$$;

revoke all on function private.prevent_agent_message_nonce_mutation()
  from public, anon, authenticated;

create trigger agent_message_nonces_no_update
  before update on public.agent_message_nonces
  for each row execute function private.prevent_agent_message_nonce_mutation();

create trigger agent_message_nonces_no_delete
  before delete on public.agent_message_nonces
  for each row execute function private.prevent_agent_message_nonce_mutation();

-- =============================================================================
-- Atomic signed-message persistence RPC (service_role only)
-- Called ONLY AFTER Node.js Ed25519 signature verification succeeds so invalid
-- signatures never consume a nonce.
-- =============================================================================
create or replace function public.submit_signed_agent_message(
  p_actor_profile_id uuid,
  p_agent_id uuid,
  p_key_id text,
  p_key_version integer,
  p_task_id uuid,
  p_recipient_agent_id uuid,
  p_message_type public.message_type,
  p_content text,
  p_nonce text,
  p_signed_at timestamptz,
  p_payload_hash text,
  p_signature_b64 text,
  p_signature_ref text,
  p_request_id text default null
)
returns table (
  message_id uuid,
  out_task_id uuid,
  out_sender_agent_id uuid,
  out_message_type public.message_type,
  out_signed_by_key_id text,
  out_signed_key_version integer,
  out_verification_status public.message_verification_status,
  out_created_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_agent_owner uuid;
  v_agent_status public.agent_status;
  v_agent_archived timestamptz;
  v_task_status public.task_status;
  v_task_archived timestamptz;
  v_assignment_status public.assignment_status;
  v_recipient_assigned boolean;
  v_key_row public.agent_keys%rowtype;
  v_message_row public.agent_messages%rowtype;
  v_now timestamptz := now();
begin
  -- Defense in depth: reject client context even if invoked unexpectedly
  if private.is_client_request() then
    raise exception 'submit_signed_agent_message is restricted to trusted server operations'
      using errcode = '42501';
  end if;

  if p_request_id is not null and p_request_id !~ '^[A-Za-z0-9._:-]{1,64}$' then
    raise exception 'INVALID_REQUEST_ID' using errcode = '22023';
  end if;

  if p_message_type not in ('text', 'proposal', 'status', 'evidence_ref') then
    raise exception 'MESSAGE_TYPE_FORBIDDEN' using errcode = '42501';
  end if;

  -- Consistent lock order: agents -> tasks -> task_assignments -> agent_keys
  select a.owner_id, a.status, a.archived_at
    into v_agent_owner, v_agent_status, v_agent_archived
  from public.agents a
  where a.id = p_agent_id
  for share;

  if not found or v_agent_owner is distinct from p_actor_profile_id then
    raise exception 'MESSAGE_UNAUTHORIZED' using errcode = '42501';
  end if;

  if v_agent_archived is not null or v_agent_status is distinct from 'active' then
    raise exception 'AGENT_INACTIVE' using errcode = 'P0001';
  end if;

  select t.status, t.archived_at
    into v_task_status, v_task_archived
  from public.tasks t
  where t.id = p_task_id
  for share;

  if not found then
    raise exception 'TASK_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_task_archived is not null
     or v_task_status not in ('open', 'assigned', 'in_progress') then
    raise exception 'TASK_NOT_ACTIVE' using errcode = 'P0001';
  end if;

  select ta.status
    into v_assignment_status
  from public.task_assignments ta
  where ta.task_id = p_task_id
    and ta.agent_id = p_agent_id
  for share;

  if not found then
    raise exception 'AGENT_NOT_ASSIGNED' using errcode = '42501';
  end if;

  if v_assignment_status not in ('accepted', 'active') then
    raise exception 'ASSIGNMENT_NOT_ELIGIBLE' using errcode = 'P0001';
  end if;

  if p_recipient_agent_id is not null then
    select exists (
      select 1
      from public.task_assignments ta
      where ta.task_id = p_task_id
        and ta.agent_id = p_recipient_agent_id
        and ta.status in ('proposed', 'accepted', 'active', 'completed')
    ) into v_recipient_assigned;

    if not v_recipient_assigned then
      raise exception 'RECIPIENT_NOT_ASSIGNED' using errcode = '42501';
    end if;
  end if;

  select *
    into v_key_row
  from public.agent_keys k
  where k.agent_id = p_agent_id
    and k.key_id = p_key_id
    and k.key_version = p_key_version
  for share;

  if not found then
    raise exception 'KEY_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_key_row.algorithm is distinct from 'ed25519' then
    raise exception 'UNSUPPORTED_KEY_ALGORITHM' using errcode = '22023';
  end if;

  if v_key_row.status is distinct from 'active' then
    raise exception 'KEY_NOT_ACTIVE' using errcode = 'P0001';
  end if;

  if v_key_row.expires_at is not null and v_key_row.expires_at <= v_now then
    raise exception 'KEY_EXPIRED' using errcode = 'P0001';
  end if;

  -- Insert verified message first; unique violation on agent_message_nonces below
  -- atomically rolls back both this insert and the audit event.
  insert into public.agent_messages (
    task_id,
    sender_agent_id,
    sender_profile_id,
    recipient_agent_id,
    message_type,
    content,
    signed_by_key_id,
    signed_key_version,
    signature_algorithm,
    signature_b64,
    signed_at,
    payload_hash,
    signature_ref,
    verification_status
  ) values (
    p_task_id,
    p_agent_id,
    null,
    p_recipient_agent_id,
    p_message_type,
    p_content,
    v_key_row.key_id,
    v_key_row.key_version,
    v_key_row.algorithm,
    p_signature_b64,
    p_signed_at,
    p_payload_hash,
    p_signature_ref,
    'verified_agent'
  )
  returning * into v_message_row;

  -- Replay guard: globally unique (agent_id, nonce) enforced by PostgreSQL
  insert into public.agent_message_nonces (
    agent_id,
    key_id,
    key_version,
    task_id,
    nonce,
    envelope_timestamp,
    payload_hash,
    message_id
  ) values (
    p_agent_id,
    v_key_row.key_id,
    v_key_row.key_version,
    p_task_id,
    p_nonce,
    p_signed_at,
    p_payload_hash,
    v_message_row.id
  );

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
    'message.accepted',
    'agent_messages',
    v_message_row.id,
    'allowed',
    p_request_id,
    jsonb_build_object(
      'task_id', p_task_id,
      'key_id', v_key_row.key_id,
      'key_version', v_key_row.key_version,
      'message_type', p_message_type,
      'verification_status', 'verified_agent'
    )
  );

  return query
    select
      v_message_row.id,
      v_message_row.task_id,
      v_message_row.sender_agent_id,
      v_message_row.message_type,
      v_message_row.signed_by_key_id,
      v_message_row.signed_key_version,
      v_message_row.verification_status,
      v_message_row.created_at;
end;
$$;

revoke all on function public.submit_signed_agent_message(
  uuid, uuid, text, integer, uuid, uuid, public.message_type, text, text, timestamptz, text, text, text, text
) from public, anon, authenticated;

grant execute on function public.submit_signed_agent_message(
  uuid, uuid, text, integer, uuid, uuid, public.message_type, text, text, timestamptz, text, text, text, text
) to service_role;
