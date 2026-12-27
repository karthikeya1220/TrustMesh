-- =============================================================================
-- TRUSTMESH Phase 1 — Initial PostgreSQL Schema
-- Security-first schema with UUID primary keys, foreign keys, constraints,
-- indexes, and non-exposed private trigger/helper schema.
-- =============================================================================

-- Non-exposed schema for internal trigger functions and RLS helpers
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

-- Enum types
create type public.profile_role as enum ('operator', 'auditor', 'admin');
create type public.agent_status as enum ('draft', 'active', 'paused', 'revoked');
create type public.agent_visibility as enum ('private', 'unlisted', 'public');
create type public.key_algorithm as enum ('ed25519', 'ecdsa_p256');
create type public.key_status as enum ('pending', 'active', 'rotated', 'revoked');
create type public.risk_level as enum ('low', 'medium', 'high', 'critical');
create type public.permission_effect as enum ('allow', 'deny');
create type public.task_status as enum (
  'draft',
  'open',
  'assigned',
  'in_progress',
  'submitted',
  'verified',
  'disputed',
  'cancelled'
);
create type public.task_visibility as enum ('private', 'organization', 'public');
create type public.task_priority as enum ('low', 'medium', 'high', 'critical');
create type public.assignment_status as enum (
  'proposed',
  'accepted',
  'declined',
  'active',
  'completed',
  'revoked'
);
create type public.message_type as enum (
  'text',
  'proposal',
  'status',
  'evidence_ref',
  'system'
);
create type public.receipt_status as enum (
  'pending',
  'approved',
  'rejected',
  'disputed'
);
create type public.reputation_source as enum (
  'receipt_approved',
  'review_submitted',
  'security_penalty',
  'manual_adjustment'
);
create type public.security_severity as enum (
  'info',
  'low',
  'medium',
  'high',
  'critical'
);
create type public.audit_outcome as enum ('allowed', 'denied', 'error');

-- =============================================================================
-- 1. profiles
-- =============================================================================
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  handle text unique,
  display_name text not null default '',
  bio text not null default '',
  avatar_url text,
  role public.profile_role not null default 'operator',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint profiles_handle_format check (
    handle is null or handle ~ '^[a-z0-9](?:[a-z0-9_-]{1,30}[a-z0-9])?$'
  ),
  constraint profiles_display_name_len check (char_length(display_name) <= 100),
  constraint profiles_bio_len check (char_length(bio) <= 500)
);

-- =============================================================================
-- 2. agents
-- =============================================================================
create table public.agents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references public.profiles (id) on delete cascade,
  slug text not null,
  display_name text not null,
  summary text not null default '',
  category text not null default 'general',
  status public.agent_status not null default 'draft',
  visibility public.agent_visibility not null default 'private',
  endpoint_label text,
  trust_score numeric(5, 2) not null default 0.00,
  verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint agents_owner_slug_unique unique (owner_id, slug),
  constraint agents_slug_format check (
    slug ~ '^[a-z0-9](?:[a-z0-9-]{1,46}[a-z0-9])?$'
  ),
  constraint agents_display_name_len check (
    char_length(display_name) between 2 and 80
  ),
  constraint agents_summary_len check (char_length(summary) <= 600),
  constraint agents_trust_score_bounds check (trust_score between 0 and 100)
);

create index agents_owner_id_idx on public.agents (owner_id);
create index agents_visibility_status_idx on public.agents (visibility, status);

-- Public read-only projection table to expose ONLY intentionally public fields
-- without exposing owner_id or internal metadata to other users or anon roles.
create table public.agent_directory (
  agent_id uuid primary key references public.agents (id) on delete cascade,
  slug text not null,
  display_name text not null,
  summary text not null,
  category text not null,
  status public.agent_status not null,
  trust_score numeric(5, 2) not null,
  verified_at timestamptz,
  published_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index agent_directory_category_idx on public.agent_directory (category);
create index agent_directory_trust_score_idx on public.agent_directory (trust_score desc);

-- =============================================================================
-- 3. agent_keys (NO private key storage — public metadata & fingerprints only)
-- =============================================================================
create table public.agent_keys (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.agents (id) on delete cascade,
  key_id text not null unique,
  algorithm public.key_algorithm not null,
  public_key_pem text not null,
  key_fingerprint text not null unique,
  status public.key_status not null default 'pending',
  expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now(),
  constraint agent_keys_key_id_format check (
    key_id ~ '^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,63}$'
  ),
  constraint agent_keys_fingerprint_hex check (
    key_fingerprint ~ '^[a-f0-9]{64}$'
  ),
  constraint agent_keys_public_key_len check (
    char_length(public_key_pem) between 32 and 4096
  )
);

create index agent_keys_agent_id_idx on public.agent_keys (agent_id);
create index agent_keys_status_idx on public.agent_keys (status);

-- =============================================================================
-- 4. agent_capabilities
-- =============================================================================
create table public.agent_capabilities (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.agents (id) on delete cascade,
  capability_key text not null,
  description text not null default '',
  input_schema jsonb not null default '{}'::jsonb,
  risk_level public.risk_level not null default 'medium',
  requires_approval boolean not null default true,
  created_at timestamptz not null default now(),
  constraint agent_capabilities_unique unique (agent_id, capability_key),
  constraint agent_capabilities_key_format check (
    capability_key ~ '^[a-z][a-z0-9_.:-]{1,63}$'
  ),
  constraint agent_capabilities_desc_len check (char_length(description) <= 400),
  constraint agent_capabilities_schema_object check (
    jsonb_typeof(input_schema) = 'object'
  )
);

create index agent_capabilities_agent_id_idx on public.agent_capabilities (agent_id);
create index agent_capabilities_risk_level_idx on public.agent_capabilities (risk_level);

-- =============================================================================
-- 5. agent_permissions
-- =============================================================================
create table public.agent_permissions (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.agents (id) on delete cascade,
  scope text not null,
  effect public.permission_effect not null default 'deny',
  resource_pattern text not null,
  granted_by uuid not null references public.profiles (id) on delete restrict,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  constraint agent_permissions_scope_len check (char_length(scope) between 2 and 80),
  constraint agent_permissions_resource_len check (
    char_length(resource_pattern) between 1 and 200
  )
);

create index agent_permissions_agent_id_idx on public.agent_permissions (agent_id);
create index agent_permissions_granted_by_idx on public.agent_permissions (granted_by);

-- =============================================================================
-- 6. tasks
-- =============================================================================
create table public.tasks (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references public.profiles (id) on delete cascade,
  title text not null,
  description text not null default '',
  status public.task_status not null default 'draft',
  visibility public.task_visibility not null default 'private',
  priority public.task_priority not null default 'medium',
  required_capabilities text[] not null default '{}',
  due_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint tasks_title_len check (char_length(title) between 3 and 140),
  constraint tasks_description_len check (char_length(description) <= 4000)
);

create index tasks_created_by_idx on public.tasks (created_by);
create index tasks_status_idx on public.tasks (status);
create index tasks_created_at_idx on public.tasks (created_at desc);

-- =============================================================================
-- 7. task_assignments
-- =============================================================================
create table public.task_assignments (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks (id) on delete cascade,
  agent_id uuid not null references public.agents (id) on delete cascade,
  assigned_by uuid not null references public.profiles (id) on delete restrict,
  status public.assignment_status not null default 'proposed',
  assigned_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint task_assignments_unique unique (task_id, agent_id)
);

create index task_assignments_task_id_idx on public.task_assignments (task_id);
create index task_assignments_agent_id_idx on public.task_assignments (agent_id);
create index task_assignments_assigned_by_idx on public.task_assignments (assigned_by);

-- =============================================================================
-- 8. agent_messages (append-only communication log per task)
-- =============================================================================
create table public.agent_messages (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks (id) on delete cascade,
  sender_agent_id uuid references public.agents (id) on delete set null,
  sender_profile_id uuid references public.profiles (id) on delete set null,
  recipient_agent_id uuid references public.agents (id) on delete set null,
  message_type public.message_type not null default 'text',
  content text not null,
  signature_ref text,
  created_at timestamptz not null default now(),
  constraint agent_messages_sender_present check (
    sender_agent_id is not null or sender_profile_id is not null
  ),
  constraint agent_messages_content_len check (
    char_length(content) between 1 and 8000
  )
);

create index agent_messages_task_created_idx on public.agent_messages (task_id, created_at);
create index agent_messages_sender_agent_idx on public.agent_messages (sender_agent_id);
create index agent_messages_sender_profile_idx on public.agent_messages (sender_profile_id);

-- =============================================================================
-- 9. task_receipts (clients may only insert pending; approval is server-only)
-- =============================================================================
create table public.task_receipts (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks (id) on delete cascade,
  assignment_id uuid not null references public.task_assignments (id) on delete cascade,
  submitted_by_agent_id uuid not null references public.agents (id) on delete restrict,
  artifact_hash text not null,
  summary text not null default '',
  status public.receipt_status not null default 'pending',
  approved_at timestamptz,
  approved_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint task_receipts_hash_hex check (artifact_hash ~ '^[a-f0-9]{64}$'),
  constraint task_receipts_summary_len check (char_length(summary) <= 2000),
  constraint task_receipts_approval_consistency check (
    (status = 'approved' and approved_at is not null and approved_by is not null)
    or (status <> 'approved' and approved_at is null and approved_by is null)
  )
);

create index task_receipts_task_id_idx on public.task_receipts (task_id);
create index task_receipts_assignment_id_idx on public.task_receipts (assignment_id);
create index task_receipts_agent_id_idx on public.task_receipts (submitted_by_agent_id);

-- =============================================================================
-- 10. reviews (immutable once submitted)
-- =============================================================================
create table public.reviews (
  id uuid primary key default gen_random_uuid(),
  task_id uuid not null references public.tasks (id) on delete cascade,
  receipt_id uuid references public.task_receipts (id) on delete set null,
  reviewer_id uuid not null references public.profiles (id) on delete cascade,
  agent_id uuid not null references public.agents (id) on delete cascade,
  rating smallint not null,
  comment text not null default '',
  created_at timestamptz not null default now(),
  constraint reviews_unique_per_task_reviewer_agent unique (task_id, reviewer_id, agent_id),
  constraint reviews_rating_range check (rating between 1 and 5),
  constraint reviews_comment_len check (char_length(comment) <= 1500)
);

create index reviews_task_id_idx on public.reviews (task_id);
create index reviews_reviewer_id_idx on public.reviews (reviewer_id);
create index reviews_agent_id_idx on public.reviews (agent_id);

-- =============================================================================
-- 11. reputation_events (server-only writer)
-- =============================================================================
create table public.reputation_events (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid not null references public.agents (id) on delete cascade,
  source_type public.reputation_source not null,
  source_id uuid,
  delta numeric(6, 2) not null,
  score_after numeric(5, 2) not null,
  reason text not null,
  created_at timestamptz not null default now(),
  constraint reputation_events_score_bounds check (score_after between 0 and 100),
  constraint reputation_events_reason_len check (char_length(reason) between 3 and 500)
);

create index reputation_events_agent_created_idx on public.reputation_events (agent_id, created_at desc);

-- =============================================================================
-- 12. security_events (immutable, server-only writer)
-- =============================================================================
create table public.security_events (
  id uuid primary key default gen_random_uuid(),
  agent_id uuid references public.agents (id) on delete set null,
  profile_id uuid references public.profiles (id) on delete set null,
  event_type text not null,
  severity public.security_severity not null default 'info',
  summary text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint security_events_type_len check (char_length(event_type) between 2 and 80),
  constraint security_events_summary_len check (char_length(summary) between 3 and 500),
  constraint security_events_details_object check (jsonb_typeof(details) = 'object')
);

create index security_events_agent_created_idx on public.security_events (agent_id, created_at desc);
create index security_events_profile_created_idx on public.security_events (profile_id, created_at desc);
create index security_events_severity_idx on public.security_events (severity);

-- =============================================================================
-- 13. audit_events (immutable, server-only writer)
-- =============================================================================
create table public.audit_events (
  id uuid primary key default gen_random_uuid(),
  actor_profile_id uuid references public.profiles (id) on delete set null,
  actor_agent_id uuid references public.agents (id) on delete set null,
  action text not null,
  resource_type text not null,
  resource_id uuid,
  outcome public.audit_outcome not null,
  request_id text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint audit_events_action_len check (char_length(action) between 2 and 100),
  constraint audit_events_resource_type_len check (char_length(resource_type) between 2 and 60),
  constraint audit_events_metadata_object check (jsonb_typeof(metadata) = 'object')
);

create index audit_events_actor_profile_created_idx on public.audit_events (actor_profile_id, created_at desc);
create index audit_events_actor_agent_created_idx on public.audit_events (actor_agent_id, created_at desc);
create index audit_events_resource_idx on public.audit_events (resource_type, resource_id);

-- =============================================================================
-- Internal Triggers (private schema — never exposed to PostgREST)
-- =============================================================================

create or replace function private.touch_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

create trigger profiles_touch_updated_at
  before update on public.profiles
  for each row execute function private.touch_updated_at();

create trigger agents_touch_updated_at
  before update on public.agents
  for each row execute function private.touch_updated_at();

create trigger tasks_touch_updated_at
  before update on public.tasks
  for each row execute function private.touch_updated_at();

create trigger task_assignments_touch_updated_at
  before update on public.task_assignments
  for each row execute function private.touch_updated_at();

create trigger task_receipts_touch_updated_at
  before update on public.task_receipts
  for each row execute function private.touch_updated_at();

-- Auto-create profile when a new auth user signs up (role always starts as 'operator')
create or replace function private.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name, role)
  values (
    new.id,
    left(coalesce(nullif(new.raw_user_meta_data ->> 'display_name', ''), split_part(new.email, '@', 1), 'Operator'), 100),
    'operator'
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.handle_new_user();

-- Keep public.agent_directory synchronized with intentionally public agent fields only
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

  if new.visibility = 'public' and new.status = 'active' then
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

create trigger agents_sync_directory
  after insert or update or delete on public.agents
  for each row execute function private.sync_agent_directory();

-- Guard profile role & id from client mutation
create or replace function private.guard_profile_immutable_fields()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('authenticated', 'anon') then
    if new.id is distinct from old.id then
      raise exception 'Profile identifier cannot be modified';
    end if;
    if new.role is distinct from old.role then
      raise exception 'Profile role is server-managed and cannot be modified by clients';
    end if;
  end if;
  return new;
end;
$$;

create trigger profiles_guard_immutable
  before update on public.profiles
  for each row execute function private.guard_profile_immutable_fields();

-- Guard agent trust_score, verified_at, and owner_id from client mutation
create or replace function private.guard_agent_server_fields()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('authenticated', 'anon') then
    if tg_op = 'INSERT' then
      new.trust_score := 0.00;
      new.verified_at := null;
    elsif tg_op = 'UPDATE' then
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

create trigger agents_guard_server_fields
  before insert or update on public.agents
  for each row execute function private.guard_agent_server_fields();

-- Prevent clients from directly marking a task as verified
create or replace function private.guard_task_verification()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('authenticated', 'anon') then
    if new.status = 'verified' and (tg_op = 'INSERT' or old.status is distinct from 'verified') then
      raise exception 'Tasks can only be marked verified by server-side receipt verification';
    end if;
    if tg_op = 'UPDATE' and new.created_by is distinct from old.created_by then
      raise exception 'Task creator cannot be reassigned by clients';
    end if;
  end if;
  return new;
end;
$$;

create trigger tasks_guard_verification
  before insert or update on public.tasks
  for each row execute function private.guard_task_verification();

-- Prevent clients from self-approving task receipts
create or replace function private.guard_receipt_insert()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('authenticated', 'anon') then
    if new.status is distinct from 'pending' or new.approved_at is not null or new.approved_by is not null then
      raise exception 'Clients may only submit pending task receipts without approval metadata';
    end if;
  end if;
  return new;
end;
$$;

create trigger task_receipts_guard_insert
  before insert on public.task_receipts
  for each row execute function private.guard_receipt_insert();

-- Enforce append-only immutability on security_events and audit_events
create or replace function private.prevent_evidence_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'Evidence records in %.% are immutable and cannot be modified or deleted', tg_table_schema, tg_table_name;
end;
$$;

create trigger security_events_immutable
  before update or delete on public.security_events
  for each row execute function private.prevent_evidence_mutation();

create trigger audit_events_immutable
  before update or delete on public.audit_events
  for each row execute function private.prevent_evidence_mutation();
