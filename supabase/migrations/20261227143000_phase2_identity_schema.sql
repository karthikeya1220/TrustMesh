-- =============================================================================
-- TRUSTMESH Phase 2.1 — Identity & Cryptographic Trust Schema
-- Forward-only migration; previous five migrations remain untouched.
--
-- DESIGN DECISIONS:
--   1. key_id remains GLOBALLY UNIQUE (enforced by existing unique constraint
--      from 20261227133500_initial_schema.sql) so replay nonces, audit logs,
--      and signature references identify a signing key unambiguously without
--      composite scoping ambiguity.
--   2. key_version is allocated ATOMICALLY via public.agent_key_counters
--      (row-locked UPSERT inside BEFORE INSERT trigger), never via MAX + 1.
--   3. NO private-key material is stored in any table (Option A: external
--      agent-held keys). No challenge or nonce tables are added in Phase 2.1.
--   4. signed_at records the envelope-claimed timestamp signed by the key,
--      NOT proof of historical acceptance time (server-recorded created_at).
-- =============================================================================

-- Enum for message signature verification state
do $$
begin
  if not exists (
    select 1 from pg_type t
    join pg_namespace n on n.oid = t.typnamespace
    where n.nspname = 'public' and t.typname = 'message_verification_status'
  ) then
    create type public.message_verification_status as enum (
      'unverified_human',
      'verified_agent'
    );
  end if;
end;
$$;

-- =============================================================================
-- 1. Atomic per-agent key version counter (server-only, never client-accessible)
-- =============================================================================
create table if not exists public.agent_key_counters (
  agent_id uuid primary key references public.agents (id) on delete restrict,
  next_version integer not null default 1,
  updated_at timestamptz not null default now(),
  constraint agent_key_counters_next_positive check (next_version >= 1)
);

revoke all on table public.agent_key_counters from public, anon, authenticated;
alter table public.agent_key_counters enable row level security;
-- Intentionally zero client policies (deny-all defense in depth).

-- =============================================================================
-- 2. Harden public.agent_keys for versioning, immutability & historical preservation
-- =============================================================================
alter table public.agent_keys
  add column if not exists key_version integer,
  add column if not exists verified_at timestamptz,
  add column if not exists rotated_at timestamptz,
  add column if not exists revoked_by uuid references public.profiles (id) on delete restrict,
  add column if not exists revocation_reason text;

-- Backfill key_version deterministically if pre-existing rows exist
with numbered as (
  select
    id,
    row_number() over (partition by agent_id order by created_at, id)::integer as ver
  from public.agent_keys
  where key_version is null
)
update public.agent_keys k
set key_version = n.ver
from numbered n
where k.id = n.id;

-- Seed counters strictly ahead of any backfilled versions
insert into public.agent_key_counters (agent_id, next_version)
select agent_id, max(key_version) + 1
from public.agent_keys
group by agent_id
on conflict (agent_id) do update
  set next_version = greatest(public.agent_key_counters.next_version, excluded.next_version),
      updated_at = now();

alter table public.agent_keys
  alter column key_version set not null;

-- Preserve historical public keys: forbid cascading deletes from agents
alter table public.agent_keys
  drop constraint agent_keys_agent_id_fkey,
  add constraint agent_keys_agent_id_fkey
    foreign key (agent_id) references public.agents (id) on delete restrict;

-- Constraints & composite unique index supporting exact FK binding on messages/receipts
alter table public.agent_keys
  add constraint agent_keys_version_positive check (key_version >= 1),
  add constraint agent_keys_agent_version_unique unique (agent_id, key_version),
  add constraint agent_keys_key_version_agent_unique unique (key_id, key_version, agent_id),
  add constraint agent_keys_public_pem_header check (
    public_key_pem like '-----BEGIN PUBLIC KEY-----%'
    and public_key_pem like '%-----END PUBLIC KEY-----%'
    and public_key_pem !~* 'PRIVATE\s+KEY'
  ),
  add constraint agent_keys_revocation_reason_len check (
    revocation_reason is null or char_length(revocation_reason) between 3 and 300
  ),
  add constraint agent_keys_lifecycle_consistency check (
    (status = 'pending' and verified_at is null and rotated_at is null and revoked_at is null)
    or (status = 'active' and verified_at is not null and rotated_at is null and revoked_at is null)
    or (status = 'rotated' and rotated_at is not null and revoked_at is null)
    or (status = 'revoked' and revoked_at is not null)
  );

create index if not exists agent_keys_agent_version_idx
  on public.agent_keys (agent_id, key_version desc);

-- Atomic key_version allocation & initial pending enforcement
create or replace function private.assign_agent_key_version()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  -- Defense in depth: never allow private key markers regardless of caller
  if new.public_key_pem ~* 'PRIVATE\s+KEY' then
    raise exception 'Private key material is strictly prohibited in agent_keys';
  end if;

  -- Reject client writes even if invoked indirectly via a privileged RPC
  if private.is_client_request() then
    raise exception 'agent_keys can only be registered via trusted server operations'
      using errcode = '42501';
  end if;

  -- Atomically allocate next monotonic key_version per agent via row-locked UPSERT
  insert into public.agent_key_counters (agent_id, next_version, updated_at)
  values (new.agent_id, 2, now())
  on conflict (agent_id) do update
    set next_version = public.agent_key_counters.next_version + 1,
        updated_at = now()
  returning next_version - 1 into new.key_version;

  -- Keys must always start pending before Proof of Possession
  new.status := 'pending';
  new.verified_at := null;
  new.rotated_at := null;
  new.revoked_at := null;
  new.revoked_by := null;

  return new;
end;
$$;

-- Protect public-key identity fields & enforce one-way terminal status transitions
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

  -- Cryptographic identity fields are permanently immutable for historical verification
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

  -- Terminal states cannot be reversed or reactivated (even by server code)
  if old.status = 'revoked' then
    raise exception 'Revoked keys are permanently terminal and cannot be modified or reactivated';
  end if;

  if old.status = 'rotated' and new.status is distinct from 'rotated' and new.status is distinct from 'revoked' then
    raise exception 'Rotated keys cannot transition to status %', new.status;
  end if;

  -- Prevent skipping PoP or forging verified_at
  if old.status = 'pending' and new.status = 'rotated' then
    raise exception 'Pending keys cannot transition directly to rotated';
  end if;

  if old.verified_at is not null and new.verified_at is distinct from old.verified_at then
    raise exception 'Key verified_at timestamp is immutable once set';
  end if;

  if old.rotated_at is not null and new.rotated_at is distinct from old.rotated_at then
    raise exception 'Key rotated_at timestamp is immutable once set';
  end if;

  return new;
end;
$$;

-- Historical public keys must never be deleted (required for auditing past signatures)
create or replace function private.prevent_agent_key_delete()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'agent_keys records are retained for historical verification and cannot be deleted';
end;
$$;

revoke all on function private.assign_agent_key_version() from public, anon, authenticated;
revoke all on function private.guard_agent_key_update() from public, anon, authenticated;
revoke all on function private.prevent_agent_key_delete() from public, anon, authenticated;

create trigger agent_keys_assign_version
  before insert on public.agent_keys
  for each row execute function private.assign_agent_key_version();

create trigger agent_keys_guard_update
  before update on public.agent_keys
  for each row execute function private.guard_agent_key_update();

create trigger agent_keys_no_delete
  before delete on public.agent_keys
  for each row execute function private.prevent_agent_key_delete();

-- Ensure agent_keys remains completely revoked from browser-accessible roles
revoke all on table public.agent_keys from public, anon, authenticated;

-- =============================================================================
-- 3. Additive signature metadata on public.agent_messages
--    (Preserves compatibility with unsigned human operator messages)
-- =============================================================================
alter table public.agent_messages
  add column if not exists signed_by_key_id text,
  add column if not exists signed_key_version integer,
  add column if not exists signature_algorithm public.key_algorithm,
  add column if not exists signature_b64 text,
  add column if not exists signed_at timestamptz,
  add column if not exists payload_hash text,
  add column if not exists verification_status public.message_verification_status not null default 'unverified_human';

alter table public.agent_messages
  add constraint agent_messages_key_composite_fkey
    foreign key (signed_by_key_id, signed_key_version, sender_agent_id)
    references public.agent_keys (key_id, key_version, agent_id)
    on delete restrict,
  add constraint agent_messages_sig_b64_format check (
    signature_b64 is null
    or (char_length(signature_b64) = 86 and signature_b64 ~ '^[A-Za-z0-9_-]{86}$')
  ),
  add constraint agent_messages_payload_hash_hex check (
    payload_hash is null or payload_hash ~ '^[a-f0-9]{64}$'
  ),
  add constraint agent_messages_verification_consistency check (
    (
      verification_status = 'verified_agent'
      and sender_agent_id is not null
      and signed_by_key_id is not null
      and signed_key_version is not null
      and signature_algorithm is not null
      and signature_b64 is not null
      and signed_at is not null
      and payload_hash is not null
      and signature_ref is not null
    )
    or (
      verification_status = 'unverified_human'
      and signed_by_key_id is null
      and signed_key_version is null
      and signature_algorithm is null
      and signature_b64 is null
      and signed_at is null
      and payload_hash is null
      and signature_ref is null
    )
  );

create index if not exists agent_messages_signed_key_idx
  on public.agent_messages (signed_by_key_id)
  where signed_by_key_id is not null;

-- Strengthen guard_agent_message_insert() to block ALL signature metadata from clients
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
    if new.verification_status is distinct from 'unverified_human'
       or new.signature_ref is not null
       or new.signed_by_key_id is not null
       or new.signed_key_version is not null
       or new.signature_algorithm is not null
       or new.signature_b64 is not null
       or new.signed_at is not null
       or new.payload_hash is not null then
      raise exception 'Clients cannot supply signature verification metadata'
        using errcode = '42501';
    end if;
  end if;
  return new;
end;
$$;

revoke all on function private.guard_agent_message_insert() from public, anon, authenticated;

-- =============================================================================
-- 4. Additive signature metadata on public.task_receipts
--    (Preserves compatibility with existing unsigned pending receipts)
-- =============================================================================
alter table public.task_receipts
  add column if not exists signed_by_key_id text,
  add column if not exists signed_key_version integer,
  add column if not exists signature_algorithm public.key_algorithm,
  add column if not exists signature_b64 text,
  add column if not exists signed_at timestamptz,
  add column if not exists payload_hash text,
  add column if not exists signature_ref text,
  add column if not exists signature_verified boolean not null default false;

alter table public.task_receipts
  add constraint task_receipts_key_composite_fkey
    foreign key (signed_by_key_id, signed_key_version, submitted_by_agent_id)
    references public.agent_keys (key_id, key_version, agent_id)
    on delete restrict,
  add constraint task_receipts_sig_b64_format check (
    signature_b64 is null
    or (char_length(signature_b64) = 86 and signature_b64 ~ '^[A-Za-z0-9_-]{86}$')
  ),
  add constraint task_receipts_payload_hash_hex check (
    payload_hash is null or payload_hash ~ '^[a-f0-9]{64}$'
  ),
  add constraint task_receipts_signature_consistency check (
    (
      signature_verified = true
      and signed_by_key_id is not null
      and signed_key_version is not null
      and signature_algorithm is not null
      and signature_b64 is not null
      and signed_at is not null
      and payload_hash is not null
      and signature_ref is not null
    )
    or (
      signature_verified = false
      and signed_by_key_id is null
      and signed_key_version is null
      and signature_algorithm is null
      and signature_b64 is null
      and signed_at is null
      and payload_hash is null
      and signature_ref is null
    )
  );

create index if not exists task_receipts_signed_key_idx
  on public.task_receipts (signed_by_key_id)
  where signed_by_key_id is not null;

-- Strengthen guard_receipt_insert() to block ALL signature metadata from clients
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

    if new.signature_verified is distinct from false
       or new.signature_ref is not null
       or new.signed_by_key_id is not null
       or new.signed_key_version is not null
       or new.signature_algorithm is not null
       or new.signature_b64 is not null
       or new.signed_at is not null
       or new.payload_hash is not null then
      raise exception 'Clients cannot supply receipt signature verification metadata'
        using errcode = '42501';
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

-- Confirm column-level grants on agent_messages & task_receipts exclude all new signature columns
revoke insert on public.agent_messages from authenticated;
grant insert (id, task_id, sender_agent_id, sender_profile_id, recipient_agent_id, message_type, content)
  on public.agent_messages to authenticated;

revoke insert on public.task_receipts from authenticated;
grant insert (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, summary, status)
  on public.task_receipts to authenticated;

-- Explicitly maintain least-privilege RLS policy check on agent_messages
drop policy if exists "agent_messages_insert_participant" on public.agent_messages;
create policy "agent_messages_insert_participant"
  on public.agent_messages for insert
  to authenticated
  with check (
    message_type <> 'system'
    and verification_status = 'unverified_human'
    and signature_ref is null
    and signed_by_key_id is null
    and signed_key_version is null
    and signature_algorithm is null
    and signature_b64 is null
    and signed_at is null
    and payload_hash is null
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
    and signature_verified = false
    and signature_ref is null
    and signed_by_key_id is null
    and signed_key_version is null
    and signature_algorithm is null
    and signature_b64 is null
    and signed_at is null
    and payload_hash is null
  );
