-- =============================================================================
-- TRUSTMESH Phase 2.2 — Key Challenges, Atomic PoP Activation & F-03/F-04/F-06
-- Forward-only migration; previous six migrations remain untouched.
-- =============================================================================

-- =============================================================================
-- 1. F-03 — Force revocation_reason = NULL for newly registered keys
-- =============================================================================
create or replace function private.assign_agent_key_version()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if new.public_key_pem ~* 'PRIVATE\s+KEY' then
    raise exception 'Private key material is strictly prohibited in agent_keys';
  end if;

  if private.is_client_request() then
    raise exception 'agent_keys can only be registered via trusted server operations'
      using errcode = '42501';
  end if;

  insert into public.agent_key_counters (agent_id, next_version, updated_at)
  values (new.agent_id, 2, now())
  on conflict (agent_id) do update
    set next_version = public.agent_key_counters.next_version + 1,
        updated_at = now()
  returning next_version - 1 into new.key_version;

  -- Keys must always start pending with zero lifecycle/revocation metadata
  new.status := 'pending';
  new.verified_at := null;
  new.rotated_at := null;
  new.revoked_at := null;
  new.revoked_by := null;
  new.revocation_reason := null;

  return new;
end;
$$;

revoke all on function private.assign_agent_key_version() from public, anon, authenticated;

-- =============================================================================
-- 2. F-04 — Prevent extending expires_at on active keys (shorten only)
-- =============================================================================
create or replace function private.guard_agent_key_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if private.is_client_request() then
    raise exception 'agent_keys can only be updated via trusted server operations'
      using errcode = '42501';
  end if;

  if new.id is distinct from old.id
     or new.agent_id is distinct from old.agent_id
     or new.key_id is distinct from old.key_id
     or new.algorithm is distinct from old.algorithm
     or new.public_key_pem is distinct from old.public_key_pem
     or new.key_fingerprint is distinct from old.key_fingerprint
     or new.key_version is distinct from old.key_version
     or new.created_at is distinct from old.created_at then
    raise exception 'agent_keys identity fields are immutable and cannot be modified';
  end if;

  if old.status = 'revoked' then
    raise exception 'Revoked keys are permanently terminal and cannot be modified or reactivated';
  end if;

  if old.status = 'rotated' and new.status is distinct from 'rotated' and new.status is distinct from 'revoked' then
    raise exception 'Rotated keys cannot transition to status %', new.status;
  end if;

  if old.status = 'pending' and new.status = 'rotated' then
    raise exception 'Pending keys cannot transition directly to rotated';
  end if;

  if old.verified_at is not null and new.verified_at is distinct from old.verified_at then
    raise exception 'Key verified_at timestamp is immutable once set';
  end if;

  if old.rotated_at is not null and new.rotated_at is distinct from old.rotated_at then
    raise exception 'Key rotated_at timestamp is immutable once set';
  end if;

  -- F-04: Active key expiration can only be shortened, never extended or cleared
  if old.status = 'active' then
    if old.expires_at is not null and new.expires_at is null then
      raise exception 'Active key expires_at cannot be cleared; rotate the key instead';
    end if;
    if old.expires_at is not null and new.expires_at > old.expires_at then
      raise exception 'Active key expires_at cannot be extended; rotate the key instead';
    end if;
  end if;

  return new;
end;
$$;

revoke all on function private.guard_agent_key_update() from public, anon, authenticated;

-- =============================================================================
-- 3. F-06 — Immutable receipt signature metadata once cryptographically verified
-- =============================================================================
create or replace function private.guard_receipt_signature_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if old.signature_verified = true then
    if new.signature_verified is distinct from old.signature_verified
       or new.signed_by_key_id is distinct from old.signed_by_key_id
       or new.signed_key_version is distinct from old.signed_key_version
       or new.signature_algorithm is distinct from old.signature_algorithm
       or new.signature_b64 is distinct from old.signature_b64
       or new.signed_at is distinct from old.signed_at
       or new.payload_hash is distinct from old.payload_hash
       or new.signature_ref is distinct from old.signature_ref
       or new.artifact_hash is distinct from old.artifact_hash then
      raise exception 'Verified receipt signature metadata is immutable';
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_receipt_signature_update() from public, anon, authenticated;

create trigger task_receipts_guard_signature_update
  before update on public.task_receipts
  for each row execute function private.guard_receipt_signature_update();

-- =============================================================================
-- 4. Phase 2.2 — Server-only Proof-of-Possession challenge table
--    Stores SHA-256 hash of raw challenge ONLY (never raw challenge secrets).
-- =============================================================================
create table public.key_challenges (
  id uuid primary key default gen_random_uuid(),
  agent_key_id uuid not null references public.agent_keys (id) on delete restrict,
  challenge_hash text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now(),
  constraint key_challenges_hash_hex check (challenge_hash ~ '^[a-f0-9]{64}$'),
  constraint key_challenges_expiry_after_create check (expires_at > created_at)
);

create index key_challenges_key_lookup_idx
  on public.key_challenges (agent_key_id, used_at, expires_at);

revoke all on table public.key_challenges from public, anon, authenticated;
alter table public.key_challenges enable row level security;
-- Intentionally zero client policies (deny-all defense in depth).

create or replace function private.guard_key_challenge_update()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id is distinct from old.id
     or new.agent_key_id is distinct from old.agent_key_id
     or new.challenge_hash is distinct from old.challenge_hash
     or new.expires_at is distinct from old.expires_at
     or new.created_at is distinct from old.created_at then
    raise exception 'key_challenges identity fields are immutable';
  end if;

  if old.used_at is not null and new.used_at is distinct from old.used_at then
    raise exception 'key_challenges used_at is immutable once consumed';
  end if;

  return new;
end;
$$;

create or replace function private.prevent_key_challenge_delete()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'key_challenges records are retained for auditability and cannot be deleted';
end;
$$;

revoke all on function private.guard_key_challenge_update() from public, anon, authenticated;
revoke all on function private.prevent_key_challenge_delete() from public, anon, authenticated;

create trigger key_challenges_guard_update
  before update on public.key_challenges
  for each row execute function private.guard_key_challenge_update();

create trigger key_challenges_no_delete
  before delete on public.key_challenges
  for each row execute function private.prevent_key_challenge_delete();

-- =============================================================================
-- 5. Phase 2.2 — Atomic challenge consumption + key activation RPC
--    Callable EXCLUSIVELY by service_role (never public/anon/authenticated).
--    Called ONLY AFTER Node.js Ed25519 signature verification succeeds so an
--    invalid signature NEVER consumes a challenge.
-- =============================================================================
create or replace function public.activate_agent_key_from_challenge(
  p_actor_profile_id uuid,
  p_agent_id uuid,
  p_key_id text,
  p_challenge_hash text,
  p_request_id text default null
)
returns table (
  activated_key_id text,
  activated_key_version integer,
  activated_at timestamptz
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_key_row public.agent_keys%rowtype;
  v_agent_owner uuid;
  v_agent_status public.agent_status;
  v_agent_archived timestamptz;
  v_challenge_row public.key_challenges%rowtype;
  v_now timestamptz := now();
begin
  -- Defense in depth: reject client context even if invoked unexpectedly
  if private.is_client_request() then
    raise exception 'activate_agent_key_from_challenge is restricted to trusted server operations'
      using errcode = '42501';
  end if;

  -- Lock order: agent -> agent_keys -> key_challenges (consistent across lifecycle operations)
  select a.owner_id, a.status, a.archived_at
    into v_agent_owner, v_agent_status, v_agent_archived
  from public.agents a
  where a.id = p_agent_id
  for share;

  if not found or v_agent_owner is distinct from p_actor_profile_id then
    raise exception 'KEY_ACTIVATION_UNAUTHORIZED' using errcode = '42501';
  end if;

  if v_agent_archived is not null or v_agent_status = 'revoked' then
    raise exception 'AGENT_INACTIVE' using errcode = 'P0001';
  end if;

  select *
    into v_key_row
  from public.agent_keys k
  where k.key_id = p_key_id
    and k.agent_id = p_agent_id
  for update;

  if not found then
    raise exception 'KEY_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_key_row.status is distinct from 'pending' then
    raise exception 'KEY_NOT_PENDING' using errcode = 'P0001';
  end if;

  if v_key_row.expires_at is not null and v_key_row.expires_at <= v_now then
    raise exception 'KEY_EXPIRED' using errcode = 'P0001';
  end if;

  select *
    into v_challenge_row
  from public.key_challenges c
  where c.agent_key_id = v_key_row.id
    and c.challenge_hash = p_challenge_hash
  for update;

  if not found then
    raise exception 'CHALLENGE_NOT_FOUND' using errcode = 'P0002';
  end if;

  if v_challenge_row.used_at is not null then
    raise exception 'CHALLENGE_ALREADY_USED' using errcode = 'P0001';
  end if;

  if v_challenge_row.expires_at <= v_now then
    raise exception 'CHALLENGE_EXPIRED' using errcode = 'P0001';
  end if;

  -- Atomic consumption + activation within caller's single transaction
  update public.key_challenges
    set used_at = v_now
  where id = v_challenge_row.id
    and used_at is null;

  update public.agent_keys
    set status = 'active',
        verified_at = v_now
  where id = v_key_row.id
    and status = 'pending';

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
    'key.verified',
    'agent_keys',
    v_key_row.id,
    'allowed',
    p_request_id,
    jsonb_build_object(
      'key_id', v_key_row.key_id,
      'key_version', v_key_row.key_version,
      'algorithm', v_key_row.algorithm
    )
  );

  return query
    select v_key_row.key_id, v_key_row.key_version, v_now;
end;
$$;

revoke all on function public.activate_agent_key_from_challenge(uuid, uuid, text, text, text)
  from public, anon, authenticated;
grant execute on function public.activate_agent_key_from_challenge(uuid, uuid, text, text, text)
  to service_role;
