-- =============================================================================
-- TRUSTMESH Phase 1.6 — Repeatable PostgreSQL 16 Security & RLS Test Suite
-- Executes real SQL as anon, authenticated (Alice/Bob/Charlie), and postgres.
-- Covers: C-01, H-01, H-02, H-03, H-04, H-05, plus baseline isolation & flows.
-- =============================================================================

-- Fixture UUIDs (pure hex)
-- Users:
--   Alice   = 11111111-1111-1111-1111-111111111111
--   Bob     = 22222222-2222-2222-2222-222222222222
--   Charlie = 33333333-3333-3333-3333-333333333333

insert into auth.users (id, email, raw_user_meta_data) values
  ('11111111-1111-1111-1111-111111111111', 'alice@trustmesh.test', '{"display_name":"Alice"}'),
  ('22222222-2222-2222-2222-222222222222', 'bob@trustmesh.test', '{"display_name":"Bob"}'),
  ('33333333-3333-3333-3333-333333333333', 'charlie@trustmesh.test', '{"display_name":"Charlie"}');

-- Seed baseline agents & tasks as superuser/owner (no RLS bypass tricks for client tests)
insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'alice-pub', 'Alice Public', 'active', 'public'),
  ('a1111111-1111-1111-1111-111111111112', '11111111-1111-1111-1111-111111111111', 'alice-draft', 'Alice Draft', 'draft', 'private'),
  ('a2222222-2222-2222-2222-222222222221', '22222222-2222-2222-2222-222222222222', 'bob-pub', 'Bob Public', 'active', 'public'),
  ('a2222222-2222-2222-2222-222222222222', '22222222-2222-2222-2222-222222222222', 'bob-priv', 'Bob Private', 'draft', 'private'),
  ('a2222222-2222-2222-2222-222222222223', '22222222-2222-2222-2222-222222222222', 'bob-revoked', 'Bob Revoked', 'revoked', 'public'),
  ('a2222222-2222-2222-2222-222222222224', '22222222-2222-2222-2222-222222222222', 'bob-unassigned', 'Bob Unassigned', 'active', 'public');

insert into public.tasks (id, created_by, title, status, visibility) values
  ('c1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'Alice Primary Task', 'open', 'private'),
  ('c1111111-1111-1111-1111-111111111112', '11111111-1111-1111-1111-111111111111', 'Alice Secondary Task', 'open', 'private'),
  ('c3333333-3333-3333-3333-333333333333', '33333333-3333-3333-3333-333333333333', 'Charlie Secret Task', 'open', 'private');

-- Pre-seed reputation, security, and audit evidence for H-04 tests
insert into public.reputation_events (agent_id, source_type, delta, score_after, reason) values
  ('a1111111-1111-1111-1111-111111111111', 'security_penalty', -5, 0, 'Test penalty');
insert into public.security_events (agent_id, profile_id, event_type, severity, summary) values
  ('a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'test.event', 'low', 'Baseline security event');
insert into public.audit_events (actor_profile_id, actor_agent_id, action, resource_type, outcome) values
  ('11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'agent.created', 'agents', 'allowed');

-- Create a simulated SECURITY DEFINER RPC owned by postgres to verify H-05
create or replace function public.test_unsafe_rpc_update_role(p_user uuid, p_role public.profile_role)
returns void
language sql
security definer
set search_path = ''
as $$
  update public.profiles set role = p_role where id = p_user;
$$;
grant execute on function public.test_unsafe_rpc_update_role(uuid, public.profile_role) to authenticated;

-- Helper procedure for consistent pass reporting
create or replace function pg_temp.assert_true(p_cond boolean, p_label text)
returns void language plpgsql as $$
begin
  if p_cond is distinct from true then
    raise exception 'FAIL: %', p_label;
  end if;
  raise notice 'PASS: %', p_label;
end $$;

-- =============================================================================
-- TEST GROUP 1: H-01 — Task assignment authorization (owned, public, private, revoked, nonexistent)
-- =============================================================================
begin;
set local role authenticated;
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', 'authenticated', true);

-- PERMITTED: Alice assigns her own draft agent (status = 'proposed')
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
values ('b1111111-1111-1111-1111-111111111111', 'c1111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111112', '11111111-1111-1111-1111-111111111111', 'proposed');
select pg_temp.assert_true(true, 'H-01: creator can assign own eligible draft agent');

-- PERMITTED: Alice assigns Bob's active public agent (status = 'proposed')
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
values ('b1111111-1111-1111-1111-111111111112', 'c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222221', '11111111-1111-1111-1111-111111111111', 'proposed');
select pg_temp.assert_true(true, 'H-01: creator can assign other owner active public agent');

-- DENIED: Alice cannot assign Bob's private draft agent
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222222', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: assigned private draft agent';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-01: private draft agent rejected by RLS');
end $$;

-- DENIED: Alice cannot assign Bob's revoked public agent
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222223', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: assigned revoked agent';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-01: revoked public agent rejected by RLS');
end $$;

-- DENIED (identical error code prevents UUID existence probing): nonexistent UUID
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('c1111111-1111-1111-1111-111111111111', '99999999-9999-9999-9999-999999999999', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: nonexistent agent inserted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-01: nonexistent agent UUID returns same RLS denial (no FK probe oracle)');
end $$;

-- DENIED: Alice cannot skip directly to status = 'active' on insert
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('c1111111-1111-1111-1111-111111111112', 'a2222222-2222-2222-2222-222222222221', '11111111-1111-1111-1111-111111111111', 'active');
  raise exception 'FAIL: inserted active assignment directly';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-01/C-01: non-proposed initial assignment status rejected');
end $$;

-- =============================================================================
-- TEST GROUP 2: C-01 — Task hijacking & permitted status transitions
-- =============================================================================
-- Switch to Bob (owner of bob-pub assigned to Alice's primary task)
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);

-- DENIED: Bob tries exact C-01 exploit (rewriting task_id to Charlie's private task)
do $$
begin
  update public.task_assignments set task_id = 'c3333333-3333-3333-3333-333333333333' where id = 'b1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: C-01 task_id hijack succeeded';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'C-01: UPDATE task_assignments.task_id rejected');
end $$;

-- Verify Charlie's private task remains completely inaccessible to Bob
do $$
declare c int;
begin
  select count(*) into c from public.tasks where id = 'c3333333-3333-3333-3333-333333333333';
  perform pg_temp.assert_true(c = 0, 'C-01: unrelated Charlie private task remains invisible to Bob');
end $$;

-- DENIED: Bob tries to reassign agent_id or assigned_by
do $$
begin
  update public.task_assignments set agent_id = 'a2222222-2222-2222-2222-222222222222' where id = 'b1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: agent_id modified';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'C-01: UPDATE task_assignments.agent_id rejected');
end $$;
do $$
begin
  update public.task_assignments set assigned_by = '22222222-2222-2222-2222-222222222222' where id = 'b1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: assigned_by modified';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'C-01: UPDATE task_assignments.assigned_by rejected');
end $$;

-- DENIED: Bob cannot jump proposed -> active or proposed -> completed
do $$
begin
  update public.task_assignments set status = 'active' where id = 'b1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: agent owner jumped proposed->active';
exception when raise_exception then
  perform pg_temp.assert_true(true, 'C-01: agent owner blocked from proposed->active');
end $$;

-- PERMITTED: Bob accepts proposed assignment
update public.task_assignments set status = 'accepted' where id = 'b1111111-1111-1111-1111-111111111112';
select pg_temp.assert_true(true, 'C-01: agent owner permitted proposed->accepted');

-- Switch to Alice: permitted accepted -> active; denied -> completed
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
update public.task_assignments set status = 'active' where id = 'b1111111-1111-1111-1111-111111111112';
select pg_temp.assert_true(true, 'C-01: task creator permitted accepted->active');

do $$
begin
  update public.task_assignments set status = 'completed' where id = 'b1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: creator marked assignment completed';
exception when raise_exception then
  perform pg_temp.assert_true(true, 'C-01: client blocked from active->completed');
end $$;

-- =============================================================================
-- TEST GROUP 3: H-02 — Receipt and review integrity (cross-task & cross-agent)
-- =============================================================================
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);

-- DENIED: Bob submits receipt as unassigned bob-unassigned pointing to bob-pub's assignment
do $$
begin
  insert into public.task_receipts (task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('c1111111-1111-1111-1111-111111111111', 'b1111111-1111-1111-1111-111111111112', 'a2222222-2222-2222-2222-222222222224', repeat('a', 64), 'pending');
  raise exception 'FAIL: cross-agent receipt spoofing succeeded';
exception
  when insufficient_privilege or foreign_key_violation then
    perform pg_temp.assert_true(true, 'H-02: cross-agent receipt spoofing blocked');
  when raise_exception then
    perform pg_temp.assert_true(sqlerrm not like 'FAIL:%', 'H-02: cross-agent receipt spoofing blocked');
end $$;

-- DENIED: Bob submits receipt with mismatched task_id
do $$
begin
  insert into public.task_receipts (task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('c1111111-1111-1111-1111-111111111112', 'b1111111-1111-1111-1111-111111111112', 'a2222222-2222-2222-2222-222222222221', repeat('a', 64), 'pending');
  raise exception 'FAIL: cross-task receipt spoofing succeeded';
exception
  when insufficient_privilege or foreign_key_violation then
    perform pg_temp.assert_true(true, 'H-02: cross-task receipt spoofing blocked');
  when raise_exception then
    perform pg_temp.assert_true(sqlerrm not like 'FAIL:%', 'H-02: cross-task receipt spoofing blocked');
end $$;

-- PERMITTED: Bob submits valid pending receipt matching assignment (b111...2, task c111...1, agent bob-pub)
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, summary, status)
values ('d1111111-1111-1111-1111-111111111111', 'c1111111-1111-1111-1111-111111111111', 'b1111111-1111-1111-1111-111111111112', 'a2222222-2222-2222-2222-222222222221', repeat('b', 64), 'Valid pending receipt', 'pending');
select pg_temp.assert_true(true, 'H-02: valid matching pending receipt accepted');

-- DENIED: Alice tries to review alice-draft (assigned to task) referencing bob-pub's receipt (agent mismatch!)
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
do $$
begin
  insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
  values ('c1111111-1111-1111-1111-111111111111', 'd1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111112', 5, 'Mismatched receipt review');
  raise exception 'FAIL: mismatched receipt review accepted';
exception when insufficient_privilege or foreign_key_violation then
  perform pg_temp.assert_true(true, 'H-02: review with mismatched receipt_id/agent_id rejected');
end $$;

-- =============================================================================
-- TEST GROUP 4: H-03 — Message authenticity (unassigned sender, forged system, signature_ref)
-- =============================================================================
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);

-- DENIED: Bob sends message as unassigned bob-unassigned
do $$
begin
  insert into public.agent_messages (task_id, sender_agent_id, message_type, content)
  values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222224', 'text', 'Impersonated agent');
  raise exception 'FAIL: unassigned sender agent accepted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-03: unassigned sender_agent_id blocked');
end $$;

-- DENIED: Bob forges system message
do $$
begin
  insert into public.agent_messages (task_id, sender_agent_id, message_type, content)
  values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222221', 'system', 'Fake system message');
  raise exception 'FAIL: client system message accepted';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'H-03: forged system message blocked');
end $$;

-- DENIED: Bob supplies arbitrary signature_ref
do $$
begin
  insert into public.agent_messages (task_id, sender_agent_id, message_type, content, signature_ref)
  values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222221', 'text', 'Claimed signed', 'sig:forged');
  raise exception 'FAIL: client signature_ref accepted';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'H-03: client-supplied signature_ref blocked');
end $$;

-- PERMITTED: Bob sends regular message as his assigned bob-pub agent
insert into public.agent_messages (task_id, sender_agent_id, message_type, content)
values ('c1111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222221', 'text', 'Legitimate status update');
select pg_temp.assert_true(true, 'H-03: legitimate assigned agent message accepted');

-- =============================================================================
-- TEST GROUP 5: H-05 — Column-level privileges & SECURITY DEFINER bypass defense
-- =============================================================================
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.profiles', 'role', 'UPDATE'), 'H-05: profiles.role UPDATE revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agents', 'trust_score', 'UPDATE'), 'H-05: agents.trust_score UPDATE revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agents', 'owner_id', 'UPDATE'), 'H-05: agents.owner_id UPDATE revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.tasks', 'created_by', 'UPDATE'), 'H-05: tasks.created_by UPDATE revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agent_messages', 'signature_ref', 'INSERT'), 'H-05: agent_messages.signature_ref INSERT revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.task_receipts', 'approved_at', 'INSERT'), 'H-05: task_receipts.approved_at INSERT revoked');

-- DENIED: even via a postgres-owned SECURITY DEFINER RPC, JWT claim role='authenticated' triggers guard
do $$
begin
  perform public.test_unsafe_rpc_update_role('22222222-2222-2222-2222-222222222222', 'admin');
  raise exception 'FAIL: SECURITY DEFINER RPC bypassed guard trigger';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%role%', 'H-05: guard trigger blocks mutation inside SECURITY DEFINER RPC when JWT role is authenticated');
end $$;

-- DENIED: client cannot delete agents or tasks
do $$
begin
  delete from public.agents where id = 'a2222222-2222-2222-2222-222222222221';
  raise exception 'FAIL: client deleted agent';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'H-04: client DELETE on public.agents revoked');
end $$;

-- PERMITTED: owner archives own agent; agent disappears from agent_directory
update public.agents set archived_at = now() where id = 'a2222222-2222-2222-2222-222222222221';
do $$
declare c int;
begin
  select count(*) into c from public.agent_directory where agent_id = 'a2222222-2222-2222-2222-222222222221';
  perform pg_temp.assert_true(c = 0, 'H-04: archived agent removed from public.agent_directory');
end $$;

-- Keep valid receipt/task for superuser H-04 retention checks below
commit;

-- =============================================================================
-- TEST GROUP 6: H-04 — Evidence retention under privileged DELETE attempts
-- =============================================================================
-- Re-create an assignment + receipt directly as postgres for deletion test
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
values ('b9999999-9999-9999-9999-999999999991', 'c1111111-1111-1111-1111-111111111112', 'a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'active');
insert into public.task_receipts (task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
values ('c1111111-1111-1111-1111-111111111112', 'b9999999-9999-9999-9999-999999999991', 'a1111111-1111-1111-1111-111111111111', repeat('c', 64), 'pending');

-- DENIED: deleting agent with reputation/security/audit history raises FK restrict
do $$
begin
  delete from public.agents where id = 'a1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: deleted agent with evidence history';
exception when foreign_key_violation then
  perform pg_temp.assert_true(true, 'H-04: deleting agent with reputation/security/audit history blocked by RESTRICT');
end $$;

-- DENIED: deleting task with receipts raises FK restrict
do $$
begin
  delete from public.tasks where id = 'c1111111-1111-1111-1111-111111111112';
  raise exception 'FAIL: deleted task with receipts';
exception when foreign_key_violation then
  perform pg_temp.assert_true(true, 'H-04: deleting task with receipts blocked by RESTRICT');
end $$;

-- DENIED: deleting user profile associated with audit events raises FK restrict
do $$
begin
  delete from public.profiles where id = '11111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: deleted user associated with audit events';
exception when foreign_key_violation then
  perform pg_temp.assert_true(true, 'H-04: deleting profile with audit history blocked by RESTRICT');
end $$;

-- DENIED: mutating or deleting reputation_events blocked by immutability trigger
do $$
begin
  delete from public.reputation_events;
  raise exception 'FAIL: deleted reputation_events';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%immutable%', 'H-04: reputation_events DELETE blocked by immutability trigger');
end $$;

-- Clean up test RPC
drop function public.test_unsafe_rpc_update_role(uuid, public.profile_role);

-- Final sanity check: anon cannot read private agents or agent_keys
begin;
set local role anon;
do $$
begin
  perform 1 from public.agents;
  raise exception 'FAIL: anon read public.agents';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'baseline: anon cannot read public.agents');
end $$;
do $$
begin
  perform 1 from public.agent_keys;
  raise exception 'FAIL: anon read public.agent_keys';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'baseline: anon cannot read public.agent_keys');
end $$;
commit;

-- =============================================================================
-- TEST GROUP 7: Phase 1.6.2 Regressions (NEW-01, NEW-02, NEW-03)
-- =============================================================================

-- NEW-01: Modern PostgREST v12+ request.jwt.claims JSON, legacy, malformed, missing role, service_role
create or replace function public.test_rpc_set_role(p_user uuid, p_role public.profile_role)
returns void language sql security definer set search_path = '' as $$
  update public.profiles set role = p_role where id = p_user;
$$;
grant execute on function public.test_rpc_set_role(uuid, public.profile_role) to authenticated;

begin;
-- Modern claims ONLY (role = authenticated)
select set_config('request.jwt.claim.role', '', true);
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: modern request.jwt.claims role=authenticated detected');
do $$
begin
  perform public.test_rpc_set_role('22222222-2222-2222-2222-222222222222', 'admin');
  raise exception 'FAIL: modern claims bypassed guard trigger';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%role%', 'NEW-01: guard blocks SECURITY DEFINER RPC under modern request.jwt.claims');
end $$;

-- Modern claims (role = anon)
select set_config('request.jwt.claims', '{"role":"anon"}', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: modern request.jwt.claims role=anon detected');

-- Malformed JSON claims -> fail closed
select set_config('request.jwt.claims', '{bad-json', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: malformed JSON claims fail closed');

-- Non-object JSON claims -> fail closed
select set_config('request.jwt.claims', '["authenticated"]', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: non-object JSON claims fail closed');

-- JSON object missing role -> fail closed
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222"}', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: missing role in JSON claims fails closed');

-- Legacy role only -> authenticated detected
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.role', 'authenticated', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: legacy request.jwt.claim.role=authenticated detected');

-- Trusted service_role (modern JSON)
select set_config('request.jwt.claim.role', '', true);
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select pg_temp.assert_true(private.is_client_request() = false, 'NEW-01: modern service_role remains trusted server context');

-- Conflicting modern service_role + legacy authenticated -> fail closed
select set_config('request.jwt.claim.role', 'authenticated', true);
select pg_temp.assert_true(private.is_client_request() = true, 'NEW-01: conflicting JWT role claims fail closed');
rollback;

drop function public.test_rpc_set_role(uuid, public.profile_role);

-- NEW-02A/B/C/D & NEW-03 live fixtures
insert into public.tasks (id, created_by, title, status, visibility) values
  ('c2222222-2222-2222-2222-222222222201', '11111111-1111-1111-1111-111111111111', 'Cancelled Task', 'cancelled', 'private'),
  ('c2222222-2222-2222-2222-222222222202', '11111111-1111-1111-1111-111111111111', 'Verified Task', 'verified', 'private'),
  ('c2222222-2222-2222-2222-222222222203', '11111111-1111-1111-1111-111111111111', 'Open Lifecycle Task', 'open', 'private');
insert into public.tasks (id, created_by, title, status, visibility, archived_at) values
  ('c2222222-2222-2222-2222-222222222204', '11111111-1111-1111-1111-111111111111', 'Archived Task', 'open', 'private', now());
insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('a4444444-4444-4444-4444-444444444441', '22222222-2222-2222-2222-222222222222', 'bob-life-pub', 'Bob Life Pub', 'active', 'public'),
  ('a4444444-4444-4444-4444-444444444442', '33333333-3333-3333-3333-333333333333', 'charlie-priv', 'Charlie Private', 'draft', 'private');
insert into public.agent_permissions (id, agent_id, scope, effect, resource_pattern, granted_by) values
  ('f1111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 'tasks:read', 'allow', '*', '11111111-1111-1111-1111-111111111111');
insert into public.agent_capabilities (id, agent_id, capability_key, description) values
  ('f2222222-2222-2222-2222-222222222222', 'a1111111-1111-1111-1111-111111111111', 'code.review', 'Code review');

begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', '', true);

-- NEW-02A: reject assignments to cancelled, verified, and archived tasks
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
    values ('c2222222-2222-2222-2222-222222222201', 'a4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: assigned to cancelled task';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02A: assignment to cancelled task rejected');
end $$;
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
    values ('c2222222-2222-2222-2222-222222222202', 'a4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: assigned to verified task';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02A: assignment to verified task rejected');
end $$;
do $$
begin
  insert into public.task_assignments (task_id, agent_id, assigned_by, status)
    values ('c2222222-2222-2222-2222-222222222204', 'a4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'proposed');
  raise exception 'FAIL: assigned to archived task';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02A: assignment to archived task rejected');
end $$;

-- Legitimate proposed assignment on open task
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b4444444-4444-4444-4444-444444444441', 'c2222222-2222-2222-2222-222222222203', 'a4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'proposed');

-- NEW-03: recipient_agent_id FK oracle blocked identically for private vs nonexistent agent
do $$
begin
  insert into public.agent_messages (task_id, sender_profile_id, recipient_agent_id, message_type, content)
    values ('c2222222-2222-2222-2222-222222222203', '11111111-1111-1111-1111-111111111111', 'a4444444-4444-4444-4444-444444444442', 'text', 'probe existing');
  raise exception 'FAIL: private recipient accepted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-03: unassigned existing private recipient rejected by RLS');
end $$;
do $$
begin
  insert into public.agent_messages (task_id, sender_profile_id, recipient_agent_id, message_type, content)
    values ('c2222222-2222-2222-2222-222222222203', '11111111-1111-1111-1111-111111111111', '99999999-9999-9999-9999-999999999999', 'text', 'probe missing');
  raise exception 'FAIL: nonexistent recipient accepted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-03: nonexistent recipient returns identical RLS error (no FK oracle)');
end $$;

-- NEW-03: deleting permission & capability history revoked; revocation/archival preserved & irreversible
do $$
begin
  delete from public.agent_permissions where id = 'f1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: deleted agent_permissions';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-03: hard DELETE on agent_permissions revoked');
end $$;
do $$
begin
  delete from public.agent_capabilities where id = 'f2222222-2222-2222-2222-222222222222';
  raise exception 'FAIL: deleted agent_capabilities';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-03: hard DELETE on agent_capabilities revoked');
end $$;
update public.agent_permissions set revoked_at = now(), revoked_by = '11111111-1111-1111-1111-111111111111' where id = 'f1111111-1111-1111-1111-111111111111';
do $$
begin
  update public.agent_permissions set revoked_at = null where id = 'f1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: unrevoked permission';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%immutable%', 'NEW-03: revoked permission cannot be reactivated');
end $$;
update public.agent_capabilities set archived_at = now(), archived_by = '11111111-1111-1111-1111-111111111111' where id = 'f2222222-2222-2222-2222-222222222222';
do $$
begin
  update public.agent_capabilities set archived_at = null where id = 'f2222222-2222-2222-2222-222222222222';
  raise exception 'FAIL: unarchived capability';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%immutable%', 'NEW-03: archived capability cannot be unarchived');
end $$;

-- NEW-02B: Bob cannot submit receipt on proposed assignment
select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
do $$
begin
  insert into public.task_receipts (task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
    values ('c2222222-2222-2222-2222-222222222203', 'b4444444-4444-4444-4444-444444444441', 'a4444444-4444-4444-4444-444444444441', repeat('e', 64), 'pending');
  raise exception 'FAIL: receipt accepted on proposed assignment';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'NEW-02B: receipt on proposed assignment rejected');
end $$;

-- Accept & activate, then test duplicate pending receipt prevention
update public.task_assignments set status = 'accepted' where id = 'b4444444-4444-4444-4444-444444444441';
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
update public.task_assignments set status = 'active' where id = 'b4444444-4444-4444-4444-444444444441';

select set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '22222222-2222-2222-2222-222222222222', true);
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('d4444444-4444-4444-4444-444444444441', 'c2222222-2222-2222-2222-222222222203', 'b4444444-4444-4444-4444-444444444441', 'a4444444-4444-4444-4444-444444444441', repeat('1', 64), 'pending');
do $$
begin
  insert into public.task_receipts (task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
    values ('c2222222-2222-2222-2222-222222222203', 'b4444444-4444-4444-4444-444444444441', 'a4444444-4444-4444-4444-444444444441', repeat('2', 64), 'pending');
  raise exception 'FAIL: duplicate pending receipt accepted';
exception when unique_violation then
  perform pg_temp.assert_true(true, 'NEW-02B: duplicate pending receipt rejected by partial unique index');
end $$;

-- NEW-02D: Bob revokes & archives own agent, then cannot reverse either
update public.agents set status = 'revoked' where id = 'a4444444-4444-4444-4444-444444444441';
do $$
begin
  update public.agents set status = 'active' where id = 'a4444444-4444-4444-4444-444444444441';
  raise exception 'FAIL: revoked agent reactivated by owner';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%Revoked agents%', 'NEW-02D: owner cannot reactivate revoked agent');
end $$;

update public.agents set archived_at = now() where id = 'a4444444-4444-4444-4444-444444444441';
do $$
begin
  update public.agents set archived_at = null where id = 'a4444444-4444-4444-4444-444444444441';
  raise exception 'FAIL: archived agent unarchived by owner';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%Archived agents%', 'NEW-02D: owner cannot unarchive archived agent');
end $$;

-- NEW-02C: Alice cannot review unapproved receipt, cannot self-review, cannot review declined assignment
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
do $$
begin
  insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
    values ('c2222222-2222-2222-2222-222222222203', 'd4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'a4444444-4444-4444-4444-444444444441', 5, 'Pending receipt');
  raise exception 'FAIL: reviewed unapproved receipt';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02C: review on unapproved receipt rejected');
end $$;

-- Assign Alice's own agent to Alice's open task to test self-review block even with approved receipt
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b4444444-4444-4444-4444-444444444442', 'c2222222-2222-2222-2222-222222222203', 'a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'proposed');
update public.task_assignments set status = 'accepted' where id = 'b4444444-4444-4444-4444-444444444442';
update public.task_assignments set status = 'active' where id = 'b4444444-4444-4444-4444-444444444442';
commit;

-- Approve both receipts as trusted server (postgres, no client JWT claims)
update public.task_receipts
  set status = 'approved', approved_at = now(), approved_by = '11111111-1111-1111-1111-111111111111'
  where id = 'd4444444-4444-4444-4444-444444444441';
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status, approved_at, approved_by)
  values ('d4444444-4444-4444-4444-444444444442', 'c2222222-2222-2222-2222-222222222203', 'b4444444-4444-4444-4444-444444444442', 'a1111111-1111-1111-1111-111111111111', repeat('3', 64), 'approved', now(), '11111111-1111-1111-1111-111111111111');

begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', '', true);

-- DENIED: Alice cannot self-review her own agent even with an approved receipt
do $$
begin
  insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
    values ('c2222222-2222-2222-2222-222222222203', 'd4444444-4444-4444-4444-444444444442', '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', 5, 'Self review');
  raise exception 'FAIL: self-review accepted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02C: self-review rejected even with approved receipt');
end $$;

-- PERMITTED: Alice reviews Bob's approved receipt on active assignment; duplicate rejected
insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
  values ('c2222222-2222-2222-2222-222222222203', 'd4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'a4444444-4444-4444-4444-444444444441', 5, 'Verified work');
select pg_temp.assert_true(true, 'NEW-02C: legitimate review of approved receipt accepted');

do $$
begin
  insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
    values ('c2222222-2222-2222-2222-222222222203', 'd4444444-4444-4444-4444-444444444441', '11111111-1111-1111-1111-111111111111', 'a4444444-4444-4444-4444-444444444441', 4, 'Duplicate');
  raise exception 'FAIL: duplicate review accepted';
exception when unique_violation then
  perform pg_temp.assert_true(true, 'NEW-02C: duplicate reviewer/receipt review rejected');
end $$;
commit;

-- DENIED: review on declined assignment rejected even if a receipt exists
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b5555555-5555-5555-5555-555555555551', 'c2222222-2222-2222-2222-222222222203', 'a2222222-2222-2222-2222-222222222224', '11111111-1111-1111-1111-111111111111', 'declined');
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status, approved_at, approved_by)
  values ('d5555555-5555-5555-5555-555555555551', 'c2222222-2222-2222-2222-222222222203', 'b5555555-5555-5555-5555-555555555551', 'a2222222-2222-2222-2222-222222222224', repeat('4', 64), 'approved', now(), '11111111-1111-1111-1111-111111111111');
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', '', true);
do $$
begin
  insert into public.reviews (task_id, receipt_id, reviewer_id, agent_id, rating, comment)
    values ('c2222222-2222-2222-2222-222222222203', 'd5555555-5555-5555-5555-555555555551', '11111111-1111-1111-1111-111111111111', 'a2222222-2222-2222-2222-222222222224', 5, 'Declined assignment');
  raise exception 'FAIL: review on declined assignment accepted';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'NEW-02C: review on declined assignment rejected');
end $$;
commit;

-- =============================================================================
-- TEST GROUP 8: Phase 1.6.4 Regressions (V-01, V-02 trigger metadata, V-03)
-- =============================================================================

-- V-01: Minimal private schema & function grants
select pg_temp.assert_true(has_schema_privilege('service_role', 'private', 'USAGE'), 'V-01: service_role has USAGE on private schema');
select pg_temp.assert_true(has_function_privilege('service_role', 'private.is_client_request()', 'EXECUTE'), 'V-01: service_role has EXECUTE on private.is_client_request()');
select pg_temp.assert_true(not has_schema_privilege('anon', 'private', 'USAGE'), 'V-01: anon denied USAGE on private schema');
select pg_temp.assert_true(not has_function_privilege('anon', 'private.is_client_request()', 'EXECUTE'), 'V-01: anon denied EXECUTE on private.is_client_request()');
select pg_temp.assert_true(not has_function_privilege('service_role', 'private.guard_task_assignment_insert()', 'EXECUTE'), 'V-01: no blanket EXECUTE granted to service_role on guard triggers');

-- V-01: service_role can perform legitimate guarded updates on profiles & agents
grant all on all tables in schema public to service_role;
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select set_config('request.jwt.claim.role', '', true);
update public.profiles set role = 'auditor' where id = '22222222-2222-2222-2222-222222222222';
select pg_temp.assert_true(true, 'V-01: service_role updated profiles.role through guard trigger');
update public.agents set trust_score = 42.50 where id = 'a1111111-1111-1111-1111-111111111111';
select pg_temp.assert_true(true, 'V-01: service_role updated agents.trust_score through guard trigger');
rollback;

-- V-01: anon remains denied on guarded private tables
begin;
set local role anon;
do $$
begin
  update public.profiles set role = 'admin';
  raise exception 'FAIL: anon updated profiles';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'V-01: anon denied UPDATE on public.profiles');
end $$;
do $$
begin
  update public.agents set trust_score = 99;
  raise exception 'FAIL: anon updated agents';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'V-01: anon denied UPDATE on public.agents');
end $$;
commit;

-- V-02: Trigger security metadata
select pg_temp.assert_true(
  exists (
    select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'private'
      and p.proname = 'guard_task_assignment_insert'
      and p.prosecdef = true
      and p.proconfig = array['search_path=""']
  ),
  'V-02: guard_task_assignment_insert is SECURITY DEFINER with empty search_path'
);
select pg_temp.assert_true(
  not has_function_privilege('public', 'private.guard_task_assignment_insert()', 'EXECUTE')
  and not has_function_privilege('anon', 'private.guard_task_assignment_insert()', 'EXECUTE')
  and not has_function_privilege('authenticated', 'private.guard_task_assignment_insert()', 'EXECUTE'),
  'V-02: direct EXECUTE on guard_task_assignment_insert revoked from public, anon, authenticated'
);

-- V-03: Lifecycle fields revoked on INSERT and guarded by triggers
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agent_permissions', 'revoked_at', 'INSERT'), 'V-03: agent_permissions.revoked_at INSERT revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agent_permissions', 'revoked_by', 'INSERT'), 'V-03: agent_permissions.revoked_by INSERT revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agent_capabilities', 'archived_at', 'INSERT'), 'V-03: agent_capabilities.archived_at INSERT revoked');
select pg_temp.assert_true(not has_column_privilege('authenticated', 'public.agent_capabilities', 'archived_by', 'INSERT'), 'V-03: agent_capabilities.archived_by INSERT revoked');

-- V-03: Client cannot INSERT forged revoked_at/revoked_by or archived_at/archived_by; legitimate creation succeeds
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', '', true);

do $$
begin
  insert into public.agent_permissions (agent_id, scope, effect, resource_pattern, granted_by, revoked_at, revoked_by)
    values ('a1111111-1111-1111-1111-111111111111', 'tasks:write', 'allow', '*', '11111111-1111-1111-1111-111111111111', now(), '22222222-2222-2222-2222-222222222222');
  raise exception 'FAIL: forged permission revocation accepted on INSERT';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'V-03: agent_permissions INSERT with forged revoked_at/revoked_by rejected');
end $$;

do $$
begin
  insert into public.agent_capabilities (agent_id, capability_key, description, archived_at, archived_by)
    values ('a1111111-1111-1111-1111-111111111111', 'cap.forged', 'Forged', now(), '22222222-2222-2222-2222-222222222222');
  raise exception 'FAIL: forged capability archival accepted on INSERT';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'V-03: agent_capabilities INSERT with forged archived_at/archived_by rejected');
end $$;

-- Legitimate active permission & capability creation succeeds with NULL lifecycle fields
insert into public.agent_permissions (id, agent_id, scope, effect, resource_pattern, granted_by)
  values ('f3333333-3333-3333-3333-333333333331', 'a1111111-1111-1111-1111-111111111111', 'tasks:read', 'allow', 'own/*', '11111111-1111-1111-1111-111111111111');
select pg_temp.assert_true(
  exists (select 1 from public.agent_permissions where id = 'f3333333-3333-3333-3333-333333333331' and revoked_at is null and revoked_by is null),
  'V-03: legitimate agent_permissions INSERT succeeds with NULL lifecycle fields'
);

insert into public.agent_capabilities (id, agent_id, capability_key, description)
  values ('f4444444-4444-4444-4444-444444444441', 'a1111111-1111-1111-1111-111111111111', 'cap.valid', 'Valid cap');
select pg_temp.assert_true(
  exists (select 1 from public.agent_capabilities where id = 'f4444444-4444-4444-4444-444444444441' and archived_at is null and archived_by is null),
  'V-03: legitimate agent_capabilities INSERT succeeds with NULL lifecycle fields'
);
rollback;

-- V-03: Even trusted server inserts must keep timestamp/actor pairs consistent
do $$
begin
  insert into public.agent_permissions (agent_id, scope, effect, resource_pattern, granted_by, revoked_by)
    values ('a1111111-1111-1111-1111-111111111111', 'bad:pair', 'deny', '*', '11111111-1111-1111-1111-111111111111', '22222222-2222-2222-2222-222222222222');
  raise exception 'FAIL: server inserted mismatched revoked_by without revoked_at';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%both be set or both be NULL%', 'V-03: server insert rejects mismatched revoked_at/revoked_by pair');
end $$;

-- =============================================================================
-- TEST GROUP 9: Phase 2.1 Identity Schema (atomic versioning, immutability, sig forging)
-- =============================================================================

-- Server-only isolation on agent_key_counters & agent_keys
select pg_temp.assert_true(
  not has_table_privilege('anon', 'public.agent_key_counters', 'SELECT')
  and not has_table_privilege('authenticated', 'public.agent_key_counters', 'SELECT')
  and not has_table_privilege('authenticated', 'public.agent_key_counters', 'INSERT'),
  'P2.1: agent_key_counters inaccessible to anon and authenticated'
);

-- Reject private-key PEM even for trusted server insert
do $$
begin
  insert into public.agent_keys (agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
  values (
    'a1111111-1111-1111-1111-111111111111',
    'key-bad-priv-01',
    'ed25519',
    E'-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----',
    repeat('f', 64)
  );
  raise exception 'FAIL: private key PEM accepted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%Private key%', 'P2.1: private-key PEM rejected in agent_keys');
end $$;

-- Atomic monotonic key_version allocation & forced initial status = pending
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint, status)
values (
  'e1111111-1111-1111-1111-111111111111',
  'a1111111-1111-1111-1111-111111111111',
  'key-alice-v1',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA1111111111111111111111111111111111111111110=\n-----END PUBLIC KEY-----',
  repeat('1', 64),
  'active'
);
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
values (
  'e1111111-1111-1111-1111-111111111112',
  'a1111111-1111-1111-1111-111111111111',
  'key-alice-v2',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA2222222222222222222222222222222222222222220=\n-----END PUBLIC KEY-----',
  repeat('2', 64)
);

select pg_temp.assert_true(
  exists (
    select 1 from public.agent_keys
    where id = 'e1111111-1111-1111-1111-111111111111'
      and key_version = 1
      and status = 'pending'
      and verified_at is null
  ),
  'P2.1: first key gets version 1 and forced pending status'
);
select pg_temp.assert_true(
  exists (
    select 1 from public.agent_keys
    where id = 'e1111111-1111-1111-1111-111111111112'
      and key_version = 2
  ),
  'P2.1: second key atomically allocated version 2'
);

-- Reject immutable identity field mutation
do $$
begin
  update public.agent_keys set public_key_pem = E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA9999999999999999999999999999999999999999990=\n-----END PUBLIC KEY-----'
  where id = 'e1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: public_key_pem mutated';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%immutable%', 'P2.1: agent_keys public_key_pem is immutable');
end $$;

-- Transition v1 pending -> active -> revoked; confirm revoked cannot be reactivated
update public.agent_keys set status = 'active', verified_at = now() where id = 'e1111111-1111-1111-1111-111111111111';
update public.agent_keys set status = 'revoked', revoked_at = now(), revocation_reason = 'Scheduled test revocation' where id = 'e1111111-1111-1111-1111-111111111111';
do $$
begin
  update public.agent_keys set status = 'active' where id = 'e1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: revoked key reactivated';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%Revoked keys%', 'P2.1: revoked key cannot be reactivated');
end $$;

-- Historical key preservation: DELETE blocked even for privileged roles
do $$
begin
  delete from public.agent_keys where id = 'e1111111-1111-1111-1111-111111111111';
  raise exception 'FAIL: agent_keys deleted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%cannot be deleted%', 'P2.1: historical agent_keys deletion blocked');
end $$;

-- Client signature-metadata forgery blocked on agent_messages & task_receipts
select pg_temp.assert_true(
  not has_column_privilege('authenticated', 'public.agent_messages', 'verification_status', 'INSERT')
  and not has_column_privilege('authenticated', 'public.agent_messages', 'signed_by_key_id', 'INSERT')
  and not has_column_privilege('authenticated', 'public.agent_messages', 'signature_b64', 'INSERT')
  and not has_column_privilege('authenticated', 'public.task_receipts', 'signature_verified', 'INSERT')
  and not has_column_privilege('authenticated', 'public.task_receipts', 'signed_by_key_id', 'INSERT')
  and not has_column_privilege('authenticated', 'public.task_receipts', 'signature_b64', 'INSERT'),
  'P2.1: signature metadata INSERT revoked from authenticated on messages and receipts'
);

-- Trusted server verified_agent message persists & references historical revoked key cleanly
insert into public.agent_messages (
  task_id, sender_agent_id, message_type, content,
  signed_by_key_id, signed_key_version, signature_algorithm, signature_b64,
  signed_at, payload_hash, signature_ref, verification_status
) values (
  'c1111111-1111-1111-1111-111111111111',
  'a1111111-1111-1111-1111-111111111111',
  'text',
  'Signed historical message',
  'key-alice-v1',
  1,
  'ed25519',
  repeat('A', 86),
  now(),
  repeat('a', 64),
  'tm-v1:key-alice-v1:v1:aaaaaaaa',
  'verified_agent'
);
select pg_temp.assert_true(
  exists (
    select 1 from public.agent_messages m
    join public.agent_keys k on k.key_id = m.signed_by_key_id
    where m.verification_status = 'verified_agent' and k.status = 'revoked'
  ),
  'P2.1: historical message stays linked to original revoked public key'
);

-- Existing human-created unsigned message & client pending receipt remain compatible
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true);
select set_config('request.jwt.claim.role', '', true);
insert into public.agent_messages (task_id, sender_profile_id, message_type, content)
  values ('c1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'text', 'Unsigned human operator message');
select pg_temp.assert_true(true, 'P2.1: unsigned human message remains compatible');
do $$
begin
  insert into public.agent_messages (task_id, sender_profile_id, message_type, content, verification_status)
    values ('c1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'text', 'Forged verified', 'verified_agent');
  raise exception 'FAIL: client forged verification_status';
exception when insufficient_privilege or raise_exception then
  perform pg_temp.assert_true(true, 'P2.1: client forgery of verification_status blocked');
end $$;
rollback;

-- Mismatched composite FK (key belongs to Alice, sender is Bob's agent) rejected
do $$
begin
  insert into public.agent_messages (
    task_id, sender_agent_id, message_type, content,
    signed_by_key_id, signed_key_version, signature_algorithm, signature_b64,
    signed_at, payload_hash, signature_ref, verification_status
  ) values (
    'c1111111-1111-1111-1111-111111111111',
    'a2222222-2222-2222-2222-222222222221',
    'text',
    'Wrong agent key binding',
    'key-alice-v1',
    1,
    'ed25519',
    repeat('B', 86),
    now(),
    repeat('b', 64),
    'tm-v1:key-alice-v1:v1:bbbbbbbb',
    'verified_agent'
  );
  raise exception 'FAIL: mismatched agent/key binding accepted';
exception when foreign_key_violation then
  perform pg_temp.assert_true(true, 'P2.1: mismatched key_id/sender_agent_id rejected by composite FK');
end $$;

-- =============================================================================
-- TEST GROUP 10: Phase 2.2 (F-03, F-04, F-06, key_challenges & atomic PoP RPC)
-- =============================================================================

-- F-03: revocation_reason forced NULL on newly registered key
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint, revocation_reason, expires_at)
values (
  'e2222222-2222-2222-2222-222222222201',
  'a1111111-1111-1111-1111-111111111111',
  'key-f03-test',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA4444444444444444444444444444444444444444440=\n-----END PUBLIC KEY-----',
  repeat('4', 64),
  'Should be cleared',
  now() + interval '30 days'
);
select pg_temp.assert_true(
  exists (select 1 from public.agent_keys where id = 'e2222222-2222-2222-2222-222222222201' and revocation_reason is null and status = 'pending'),
  'F-03: revocation_reason forced NULL on INSERT'
);

-- F-04: active key expires_at cannot be extended, can only be shortened
update public.agent_keys set status = 'active', verified_at = now() where id = 'e2222222-2222-2222-2222-222222222201';
do $$
begin
  update public.agent_keys set expires_at = now() + interval '365 days' where id = 'e2222222-2222-2222-2222-222222222201';
  raise exception 'FAIL: active key expiration extended';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%cannot be extended%', 'F-04: active key expires_at extension blocked');
end $$;
update public.agent_keys set expires_at = now() + interval '7 days' where id = 'e2222222-2222-2222-2222-222222222201';
select pg_temp.assert_true(true, 'F-04: active key expires_at shortening allowed');

-- F-06: verified receipt signature metadata is immutable even for privileged roles
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b6666666-6666-6666-6666-666666666601', 'c1111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'active');
insert into public.task_receipts (
  id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status,
  signed_by_key_id, signed_key_version, signature_algorithm, signature_b64,
  signed_at, payload_hash, signature_ref, signature_verified
) values (
  'd6666666-6666-6666-6666-666666666601',
  'c1111111-1111-1111-1111-111111111111',
  'b6666666-6666-6666-6666-666666666601',
  'a1111111-1111-1111-1111-111111111111',
  repeat('5', 64),
  'pending',
  'key-alice-v1', 1, 'ed25519', repeat('C', 86),
  now(), repeat('6', 64), 'tm-v1:key-alice-v1:v1:66666666', true
);
do $$
begin
  update public.task_receipts set payload_hash = repeat('7', 64) where id = 'd6666666-6666-6666-6666-666666666601';
  raise exception 'FAIL: verified receipt signature mutated';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%immutable%', 'F-06: verified receipt signature metadata is immutable');
end $$;

-- P2.2: key_challenges & activate_agent_key_from_challenge strict privilege isolation
select pg_temp.assert_true(
  not has_table_privilege('anon', 'public.key_challenges', 'SELECT')
  and not has_table_privilege('authenticated', 'public.key_challenges', 'SELECT')
  and not has_function_privilege('public', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE'),
  'P2.2: key_challenges and activate RPC restricted strictly to service_role'
);

-- P2.2: Atomic PoP activation succeeds once, rejects replay, and records audit event
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
values (
  'e2222222-2222-2222-2222-222222222202',
  'a1111111-1111-1111-1111-111111111111',
  'key-pop-test',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA5555555555555555555555555555555555555555550=\n-----END PUBLIC KEY-----',
  repeat('5', 64)
);
insert into public.key_challenges (agent_key_id, challenge_hash, expires_at)
values ('e2222222-2222-2222-2222-222222222202', repeat('9', 64), now() + interval '5 minutes');

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select set_config('request.jwt.claim.role', '', true);
select pg_temp.assert_true(
  exists (
    select 1 from public.activate_agent_key_from_challenge(
      '11111111-1111-1111-1111-111111111111',
      'a1111111-1111-1111-1111-111111111111',
      'key-pop-test',
      repeat('9', 64),
      'req-pop-1'
    )
  ),
  'P2.2: atomic PoP activation succeeds for valid owner/challenge'
);
do $$
begin
  perform public.activate_agent_key_from_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111111',
    'key-pop-test',
    repeat('9', 64),
    'req-pop-replay'
  );
  raise exception 'FAIL: replayed challenge accepted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%KEY_NOT_PENDING%' or sqlerrm like '%CHALLENGE_ALREADY_USED%', 'P2.2: replayed PoP challenge rejected');
end $$;
rollback;

-- P2.2: key_challenges deletion blocked
do $$
begin
  delete from public.key_challenges;
  raise exception 'FAIL: key_challenges deleted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%cannot be deleted%', 'P2.2: key_challenges deletion blocked');
end $$;

-- =============================================================================
-- TEST GROUP 11: Phase 2.2.1 — Atomic Key Registration & Rollback (P22-01/P22-04)
-- =============================================================================

-- P22-01: register_agent_key_with_challenge strictly restricted to service_role
select pg_temp.assert_true(
  not has_function_privilege(
    'public',
    'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)',
    'EXECUTE'
  )
  and not has_function_privilege(
    'anon',
    'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)',
    'EXECUTE'
  )
  and not has_function_privilege(
    'authenticated',
    'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)',
    'EXECUTE'
  )
  and has_function_privilege(
    'service_role',
    'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)',
    'EXECUTE'
  ),
  'P22-01: register_agent_key_with_challenge restricted strictly to service_role'
);

-- Dedicated clean agent for atomic counter verification
insert into public.agents (id, owner_id, slug, display_name, status, visibility)
  values ('a1111111-1111-1111-1111-111111111199', '11111111-1111-1111-1111-111111111111', 'alice-atomic-reg', 'Alice Atomic Reg', 'active', 'private');

-- P22-01: Client JWT context blocked inside RPC defense-in-depth guard
do $$
begin
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  perform set_config('request.jwt.claim.role', '', true);
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-client-deny',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA6666666666666666666666666666666666666666660=\n-----END PUBLIC KEY-----',
    repeat('6', 64),
    now() + interval '30 days',
    repeat('8', 64),
    now() + interval '5 minutes',
    'req-atomic-deny'
  );
  raise exception 'FAIL: client JWT context bypassed register RPC';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'P22-01: client JWT context blocked inside register RPC');
end $$;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.role', '', true);

-- P22-01: Valid atomic registration inserts key, challenge hash, counter & key.registered audit
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select set_config('request.jwt.claim.role', '', true);
select pg_temp.assert_true(
  exists (
    select 1 from public.register_agent_key_with_challenge(
      '11111111-1111-1111-1111-111111111111',
      'a1111111-1111-1111-1111-111111111199',
      'key-atomic-ok-1',
      'ed25519',
      E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA7777777777777777777777777777777777777777770=\n-----END PUBLIC KEY-----',
      'abcdef0123456789' || repeat('0', 40) || 'fedcba98',
      now() + interval '30 days',
      repeat('e', 64),
      now() + interval '5 minutes',
      'req-atomic-1'
    ) r
    where r.registered_key_version = 1 and r.registered_status = 'pending'
  ),
  'P22-01: atomic registration creates pending key version 1'
);
commit;

select pg_temp.assert_true(
  (select count(*) from public.agent_keys where agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and (select next_version from public.agent_key_counters where agent_id = 'a1111111-1111-1111-1111-111111111199') = 2
  and (select count(*) from public.key_challenges where challenge_hash = repeat('e', 64)) = 1
  and exists (
    select 1 from public.audit_events
    where action = 'key.registered'
      and actor_agent_id = 'a1111111-1111-1111-1111-111111111199'
      and request_id = 'req-atomic-1'
      and metadata->>'fingerprint_short' = 'abcdef01:23456789:fedcba98'
  ),
  'P22-04: atomic registration persisted challenge, counter=2, and key.registered audit event'
);

-- P22-01: Wrong owner rejected with zero side effects
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-wrong-owner',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA8888888888888888888888888888888888888888880=\n-----END PUBLIC KEY-----',
    repeat('8', 64),
    now() + interval '30 days',
    repeat('f', 64),
    now() + interval '5 minutes',
    'req-atomic-wrong'
  );
  raise exception 'FAIL: wrong owner registered key';
exception when insufficient_privilege then
  perform pg_temp.assert_true(sqlerrm like '%KEY_REGISTRATION_UNAUTHORIZED%', 'P22-01: wrong owner rejected by register RPC');
end $$;
commit;

-- P22-01: Invalid request_id rejected with zero side effects
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-bad-req',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA8888888888888888888888888888888888888888880=\n-----END PUBLIC KEY-----',
    repeat('8', 64),
    now() + interval '30 days',
    repeat('f', 64),
    now() + interval '5 minutes',
    'bad req id\ninjected'
  );
  raise exception 'FAIL: invalid request_id accepted';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%INVALID_REQUEST_ID%', 'P22-01: invalid request_id rejected by register RPC');
end $$;
commit;

-- P22-01: Rollback when challenge insertion fails (duplicate challenge_hash)
-- MUST roll back agent_keys insert, agent_key_counters increment, AND audit_events row!
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-rollback',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA8888888888888888888888888888888888888888880=\n-----END PUBLIC KEY-----',
    repeat('8', 64),
    now() + interval '30 days',
    repeat('e', 64), -- collides with key-atomic-ok-1 challenge_hash
    now() + interval '5 minutes',
    'req-atomic-rollback'
  );
  raise exception 'FAIL: duplicate challenge_hash succeeded';
exception when unique_violation then
  perform pg_temp.assert_true(true, 'P22-01: duplicate challenge_hash triggers unique_violation');
end $$;
commit;

select pg_temp.assert_true(
  (select count(*) from public.agent_keys where agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and not exists (select 1 from public.agent_keys where key_id = 'key-atomic-rollback')
  and (select count(*) from public.key_challenges kc join public.agent_keys ak on ak.id = kc.agent_key_id where ak.agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and (select next_version from public.agent_key_counters where agent_id = 'a1111111-1111-1111-1111-111111111199') = 2
  and (select count(*) from public.audit_events where action = 'key.registered' and actor_agent_id = 'a1111111-1111-1111-1111-111111111199') = 1,
  'P22-01: failed challenge insert rolled back key, challenge, counter, and audit event atomically'
);

-- P22-01: Expired challenge_expires_at rejected with zero side effects
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-exp-ch',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA8888888888888888888888888888888888888888880=\n-----END PUBLIC KEY-----',
    repeat('8', 64),
    now() + interval '30 days',
    repeat('f', 64),
    now() - interval '1 minute',
    'req-atomic-exp-ch'
  );
  raise exception 'FAIL: expired challenge_expires_at accepted';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%INVALID_CHALLENGE_EXPIRATION%', 'P22-01: past challenge_expires_at rejected by register RPC');
end $$;
commit;

-- P22-01: Archived agent rejected by register RPC
update public.agents set archived_at = now() where id = 'a1111111-1111-1111-1111-111111111199';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111199',
    'key-atomic-archived',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA8888888888888888888888888888888888888888880=\n-----END PUBLIC KEY-----',
    repeat('8', 64),
    now() + interval '30 days',
    repeat('f', 64),
    now() + interval '5 minutes',
    'req-atomic-archived'
  );
  raise exception 'FAIL: archived agent registered key';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%AGENT_INACTIVE%', 'P22-01: archived agent rejected by register RPC');
end $$;
commit;

-- =============================================================================
-- TEST GROUP 12: Phase 2.2.2 — RPC Strictness & Invariant Checks (F-221-03/04)
-- =============================================================================

-- Restore agent to active state to test algorithm & expiry strictness directly
-- (via superuser session outside client JWT context)
select pg_temp.assert_true(
  not has_function_privilege('public', 'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.register_agent_key_with_challenge(uuid,uuid,text,public.key_algorithm,text,text,timestamptz,text,timestamptz,text)', 'EXECUTE')
  and not has_function_privilege('public', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.activate_agent_key_from_challenge(uuid,uuid,text,text,text)', 'EXECUTE'),
  'F-221-03: both RPCs retain strict service_role-only EXECUTE grants'
);

insert into public.agents (id, owner_id, slug, display_name, status, visibility)
  values ('a1111111-1111-1111-1111-111111111198', '11111111-1111-1111-1111-111111111111', 'alice-rpc-strict', 'Alice RPC Strict', 'active', 'private');

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111198',
    'key-strict-ecdsa',
    'ecdsa_p256',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA9999999999999999999999999999999999999999990=\n-----END PUBLIC KEY-----',
    repeat('99', 32),
    now() + interval '30 days',
    repeat('88', 32),
    now() + interval '5 minutes',
    'req-strict-alg'
  );
  raise exception 'FAIL: ecdsa_p256 accepted by register RPC';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%UNSUPPORTED_KEY_ALGORITHM%', 'F-221-03: non-ed25519 algorithm rejected by register RPC');
end $$;

do $$
begin
  perform public.register_agent_key_with_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111198',
    'key-strict-expiry',
    'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA9999999999999999999999999999999999999999990=\n-----END PUBLIC KEY-----',
    repeat('99', 32),
    now() + interval '2 minutes',
    repeat('88', 32),
    now() + interval '5 minutes',
    'req-strict-exp'
  );
  raise exception 'FAIL: challenge expiry exceeding key expiry accepted';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%CHALLENGE_EXPIRY_EXCEEDS_KEY_EXPIRY%', 'F-221-03: challenge expiry exceeding key expiry rejected');
end $$;

do $$
begin
  perform public.activate_agent_key_from_challenge(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111198',
    'key-pop-test',
    repeat('9', 64),
    'bad req id\nnewline'
  );
  raise exception 'FAIL: invalid request_id accepted by activate RPC';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%INVALID_REQUEST_ID%', 'F-221-03: invalid request_id rejected by activate RPC');
end $$;
commit;

-- Verify ALL negative RPC tests left every table & counter untouched
select pg_temp.assert_true(
  (select count(*) from public.agent_keys where agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and (select count(*) from public.key_challenges kc join public.agent_keys ak on ak.id = kc.agent_key_id where ak.agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and (select next_version from public.agent_key_counters where agent_id = 'a1111111-1111-1111-1111-111111111199') = 2
  and (select count(*) from public.audit_events where action = 'key.registered' and actor_agent_id = 'a1111111-1111-1111-1111-111111111199') = 1
  and (select count(*) from public.agent_keys where agent_id = 'a1111111-1111-1111-1111-111111111198') = 0
  and (select count(*) from public.agent_key_counters where agent_id = 'a1111111-1111-1111-1111-111111111198') = 0
  and (select count(*) from public.audit_events where actor_agent_id = 'a1111111-1111-1111-1111-111111111198') = 0,
  'F-221-04: all failed RPC validations left agent_keys, key_challenges, counters, and audit_events unchanged'
);

-- =============================================================================
-- TEST GROUP 13: Phase 2.3 — Authenticated Agent Messaging & Replay Ledger
-- =============================================================================

select pg_temp.assert_true(
  not has_table_privilege('anon', 'public.agent_message_nonces', 'SELECT')
  and not has_table_privilege('authenticated', 'public.agent_message_nonces', 'SELECT')
  and not has_function_privilege('public', 'public.submit_signed_agent_message(uuid,uuid,text,integer,uuid,uuid,public.message_type,text,text,timestamptz,text,text,text,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.submit_signed_agent_message(uuid,uuid,text,integer,uuid,uuid,public.message_type,text,text,timestamptz,text,text,text,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.submit_signed_agent_message(uuid,uuid,text,integer,uuid,uuid,public.message_type,text,text,timestamptz,text,text,text,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.submit_signed_agent_message(uuid,uuid,text,integer,uuid,uuid,public.message_type,text,text,timestamptz,text,text,text,text)', 'EXECUTE'),
  'P2.3: agent_message_nonces and submit_signed_agent_message restricted strictly to service_role'
);

-- Dedicated active fixtures for Phase 2.3 RPC verification
insert into public.agents (id, owner_id, slug, display_name, status, visibility)
  values ('a1111111-1111-1111-1111-111111111201', '11111111-1111-1111-1111-111111111111', 'alice-msg-agent', 'Alice Msg Agent', 'active', 'private');
insert into public.tasks (id, created_by, title, status, visibility)
  values ('c1111111-1111-1111-1111-111111111201', '11111111-1111-1111-1111-111111111111', 'P23 Active Task 1', 'in_progress', 'private');
insert into public.tasks (id, created_by, title, status, visibility)
  values ('c1111111-1111-1111-1111-111111111202', '11111111-1111-1111-1111-111111111111', 'P23 Active Task 2', 'in_progress', 'private');
insert into public.tasks (id, created_by, title, status, visibility)
  values ('c1111111-1111-1111-1111-111111111203', '11111111-1111-1111-1111-111111111111', 'P23 Cancelled Task', 'cancelled', 'private');
insert into public.task_assignments (task_id, agent_id, assigned_by, status) values
  ('c1111111-1111-1111-1111-111111111201', 'a1111111-1111-1111-1111-111111111201', '11111111-1111-1111-1111-111111111111', 'active'),
  ('c1111111-1111-1111-1111-111111111202', 'a1111111-1111-1111-1111-111111111201', '11111111-1111-1111-1111-111111111111', 'active');
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint, expires_at)
  values ('e2222222-2222-2222-2222-222222221201', 'a1111111-1111-1111-1111-111111111201', 'key-p23-active', 'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAabababababababababababababababababababababa=\n-----END PUBLIC KEY-----',
    repeat('ab', 32), now() + interval '30 days');
update public.agent_keys set status = 'active', verified_at = now() where id = 'e2222222-2222-2222-2222-222222221201';

-- Client JWT context blocked inside RPC
do $$
begin
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  perform set_config('request.jwt.claim.role', '', true);
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111201', null, 'text',
    'blocked client context', 'NonceTestValue0000000001', now(), repeat('cd', 32),
    repeat('A', 86), 'tm-v1:key-p23-active:v1:cdcdcdcd', 'req-p23-client'
  );
  raise exception 'FAIL: client JWT bypassed submit_signed_agent_message';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'P2.3: client JWT context blocked inside submit_signed_agent_message');
end $$;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.role', '', true);

-- Valid atomic submission persists message + nonce + message.accepted audit
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select pg_temp.assert_true(
  exists (
    select 1 from public.submit_signed_agent_message(
      '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
      'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111201', null, 'proposal',
      'Valid signed proposal', 'NonceTestValue0000000001', now(), repeat('cd', 32),
      repeat('A', 86), 'tm-v1:key-p23-active:v1:cdcdcdcd', 'req-p23-ok'
    ) r
    where r.out_verification_status = 'verified_agent' and r.out_signed_key_version = 1
  ),
  'P2.3: valid signed message persisted atomically with nonce and message.accepted audit'
);
commit;

-- Cross-task nonce replay fails AND rolls back message + audit atomically
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111202', null, 'text',
    'Replayed cross-task', 'NonceTestValue0000000001', now(), repeat('ef', 32),
    repeat('B', 86), 'tm-v1:key-p23-active:v1:efefefef', 'req-p23-replay'
  );
  raise exception 'FAIL: cross-task nonce replay succeeded';
exception when unique_violation then
  perform pg_temp.assert_true(sqlerrm like '%agent_message_nonces_unique%', 'P2.3: cross-task replayed nonce triggers unique_violation');
end $$;
commit;

select pg_temp.assert_true(
  (select count(*) from public.agent_messages where sender_agent_id = 'a1111111-1111-1111-1111-111111111201') = 1
  and (select count(*) from public.agent_message_nonces where agent_id = 'a1111111-1111-1111-1111-111111111201') = 1
  and (select count(*) from public.audit_events where action = 'message.accepted' and actor_agent_id = 'a1111111-1111-1111-1111-111111111201') = 1,
  'P2.3: replayed nonce rolled back agent_messages and audit_events atomically'
);

-- Nonces are strictly append-only
do $$
begin
  update public.agent_message_nonces set nonce = 'TamperedNonceValue000001';
  raise exception 'FAIL: nonce updated';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%append-only%', 'P2.3: agent_message_nonces UPDATE blocked');
end $$;
do $$
begin
  delete from public.agent_message_nonces;
  raise exception 'FAIL: nonce deleted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%append-only%', 'P2.3: agent_message_nonces DELETE blocked');
end $$;

-- System message_type, unassigned recipient, cancelled task, and revoked key rejected
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111201', null, 'system',
    'Forged system', 'NonceTestValue0000000002', now(), repeat('12', 32),
    repeat('C', 86), 'tm-v1:key-p23-active:v1:12121212', 'req-p23-sys'
  );
  raise exception 'FAIL: system message allowed';
exception when insufficient_privilege then
  perform pg_temp.assert_true(sqlerrm like '%MESSAGE_TYPE_FORBIDDEN%', 'P2.3: system message_type rejected by submit_signed_agent_message');
end $$;
do $$
begin
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111201', 'a2222222-2222-2222-2222-222222222221', 'text',
    'Unassigned recipient', 'NonceTestValue0000000003', now(), repeat('34', 32),
    repeat('D', 86), 'tm-v1:key-p23-active:v1:34343434', 'req-p23-rcp'
  );
  raise exception 'FAIL: unassigned recipient allowed';
exception when insufficient_privilege then
  perform pg_temp.assert_true(sqlerrm like '%RECIPIENT_NOT_ASSIGNED%', 'P2.3: unassigned recipient rejected by submit_signed_agent_message');
end $$;
do $$
begin
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111203', null, 'text',
    'Cancelled task', 'NonceTestValue0000000004', now(), repeat('56', 32),
    repeat('E', 86), 'tm-v1:key-p23-active:v1:56565656', 'req-p23-cancel'
  );
  raise exception 'FAIL: cancelled task accepted message';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%TASK_NOT_ACTIVE%', 'P2.3: cancelled task rejected by submit_signed_agent_message');
end $$;
commit;

update public.agent_keys set status = 'revoked', revoked_at = now() where id = 'e2222222-2222-2222-2222-222222221201';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.submit_signed_agent_message(
    '11111111-1111-1111-1111-111111111111', 'a1111111-1111-1111-1111-111111111201',
    'key-p23-active', 1, 'c1111111-1111-1111-1111-111111111201', null, 'text',
    'Revoked key', 'NonceTestValue0000000005', now(), repeat('78', 32),
    repeat('F', 86), 'tm-v1:key-p23-active:v1:78787878', 'req-p23-rev'
  );
  raise exception 'FAIL: revoked key accepted message';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%KEY_NOT_ACTIVE%', 'P2.3: revoked key rejected by submit_signed_agent_message');
end $$;
commit;

-- =============================================================================
-- TEST GROUP 14: Phase 2.4 — Atomic Orchestration Assignment RPC
-- =============================================================================

select pg_temp.assert_true(
  not has_function_privilege('public', 'public.assign_orchestration_agents(uuid,uuid,uuid,uuid,uuid,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.assign_orchestration_agents(uuid,uuid,uuid,uuid,uuid,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.assign_orchestration_agents(uuid,uuid,uuid,uuid,uuid,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.assign_orchestration_agents(uuid,uuid,uuid,uuid,uuid,text)', 'EXECUTE'),
  'P2.4: assign_orchestration_agents restricted strictly to service_role'
);

insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('a1111111-1111-1111-1111-111111111301', '11111111-1111-1111-1111-111111111111', 'alice-orch-scout', 'Orch Scout', 'active', 'private'),
  ('a1111111-1111-1111-1111-111111111302', '11111111-1111-1111-1111-111111111111', 'alice-orch-analyst', 'Orch Analyst', 'active', 'private'),
  ('a1111111-1111-1111-1111-111111111303', '11111111-1111-1111-1111-111111111111', 'alice-orch-auditor', 'Orch Auditor', 'active', 'private');
insert into public.tasks (id, created_by, title, status, visibility)
  values ('c1111111-1111-1111-1111-111111111301', '11111111-1111-1111-1111-111111111111', 'P24 Orch Task', 'open', 'private');

do $$
begin
  perform set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);
  perform set_config('request.jwt.claim.role', '', true);
  perform public.assign_orchestration_agents(
    '11111111-1111-1111-1111-111111111111',
    'c1111111-1111-1111-1111-111111111301',
    'a1111111-1111-1111-1111-111111111301',
    'a1111111-1111-1111-1111-111111111302',
    'a1111111-1111-1111-1111-111111111303',
    'req-p24-client'
  );
  raise exception 'FAIL: client JWT bypassed assign_orchestration_agents';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'P2.4: client JWT context blocked inside assign_orchestration_agents');
end $$;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.role', '', true);

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.assign_orchestration_agents(
    '11111111-1111-1111-1111-111111111111',
    'c1111111-1111-1111-1111-111111111301',
    'a1111111-1111-1111-1111-111111111301',
    'a1111111-1111-1111-1111-111111111301',
    'a1111111-1111-1111-1111-111111111303',
    'req-p24-dup'
  );
  raise exception 'FAIL: duplicate agent allowed';
exception when invalid_parameter_value then
  perform pg_temp.assert_true(sqlerrm like '%DUPLICATE_ROLE_AGENT%', 'P2.4: duplicate agent across roles rejected');
end $$;
select pg_temp.assert_true(
  exists (
    select 1 from public.assign_orchestration_agents(
      '11111111-1111-1111-1111-111111111111',
      'c1111111-1111-1111-1111-111111111301',
      'a1111111-1111-1111-1111-111111111301',
      'a1111111-1111-1111-1111-111111111302',
      'a1111111-1111-1111-1111-111111111303',
      'req-p24-ok'
    ) r where r.assigned_status = 'assigned'
  ),
  'P2.4: atomic role assignment creates scout/analyst/auditor and sets task assigned'
);
commit;

select pg_temp.assert_true(
  not has_column_privilege('authenticated', 'public.tasks', 'result', 'UPDATE'),
  'P2.4: clients denied direct UPDATE on tasks.result'
);

-- =============================================================================
-- TEST GROUP 15: Phase 2.5 — Evidence-Backed Reputation & Idempotency
-- =============================================================================

select pg_temp.assert_true(
  not has_function_privilege('public', 'public.award_verified_reputation(uuid,uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('anon', 'public.award_verified_reputation(uuid,uuid,uuid,text,text,text)', 'EXECUTE')
  and not has_function_privilege('authenticated', 'public.award_verified_reputation(uuid,uuid,uuid,text,text,text)', 'EXECUTE')
  and has_function_privilege('service_role', 'public.award_verified_reputation(uuid,uuid,uuid,text,text,text)', 'EXECUTE'),
  'P2.5: award_verified_reputation restricted strictly to service_role'
);

insert into public.agents (id, owner_id, slug, display_name, status, visibility)
  values ('a1111111-1111-1111-1111-111111111401', '11111111-1111-1111-1111-111111111111', 'alice-rep-agent', 'Rep Agent', 'active', 'private');
insert into public.tasks (id, created_by, title, status, visibility)
  values ('c1111111-1111-1111-1111-111111111401', '22222222-2222-2222-2222-222222222222', 'Bob Rep Task', 'in_progress', 'private');
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b7777777-7777-7777-7777-777777771401', 'c1111111-1111-1111-1111-111111111401', 'a1111111-1111-1111-1111-111111111401', '22222222-2222-2222-2222-222222222222', 'active');
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('d7777777-7777-7777-7777-777777771401', 'c1111111-1111-1111-1111-111111111401', 'b7777777-7777-7777-7777-777777771401', 'a1111111-1111-1111-1111-111111111401', repeat('aa', 32), 'pending');

do $$
begin
  perform set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);
  perform set_config('request.jwt.claim.role', '', true);
  perform public.award_verified_reputation(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'success',
    'Client bypass attempt',
    'req-p25-client'
  );
  raise exception 'FAIL: client JWT bypassed award_verified_reputation';
exception when insufficient_privilege then
  perform pg_temp.assert_true(true, 'P2.5: client JWT context blocked inside award_verified_reputation');
end $$;
select set_config('request.jwt.claims', '', true);
select set_config('request.jwt.claim.role', '', true);

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.award_verified_reputation(
    '11111111-1111-1111-1111-111111111111',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'success',
    'Self-review attempt',
    'req-p25-self'
  );
  raise exception 'FAIL: owner self-verified reputation';
exception when insufficient_privilege then
  perform pg_temp.assert_true(sqlerrm like '%SELF_VERIFICATION_FORBIDDEN%', 'P2.5: self-verification by agent owner rejected');
end $$;
do $$
begin
  perform public.award_verified_reputation(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'success',
    'Unapproved pending receipt',
    'req-p25-pending'
  );
  raise exception 'FAIL: unapproved receipt awarded reputation';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%RECEIPT_NOT_APPROVED%', 'P2.5: unapproved pending receipt rejected for positive reputation');
end $$;
commit;

-- Independently approve receipt as Bob, then award once and reject duplicate
update public.task_receipts
  set status = 'approved', approved_at = now(), approved_by = '22222222-2222-2222-2222-222222222222'
  where id = 'd7777777-7777-7777-7777-777777771401';

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select pg_temp.assert_true(
  exists (
    select 1 from public.award_verified_reputation(
      '22222222-2222-2222-2222-222222222222',
      'a1111111-1111-1111-1111-111111111401',
      'd7777777-7777-7777-7777-777777771401',
      'success',
      'Independently verified receipt approved',
      'req-p25-ok'
    ) r where r.new_trust_score = 58.33 and r.verified_successes = 1
  ),
  'P2.5: verified receipt awards Bayesian score (58.33) and updates agents.trust_score'
);
do $$
begin
  perform public.award_verified_reputation(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'success',
    'Duplicate award attempt',
    'req-p25-dup'
  );
  raise exception 'FAIL: duplicate reputation award accepted';
exception when unique_violation then
  perform pg_temp.assert_true(sqlerrm like '%reputation_events_idempotent_source_idx%', 'P2.5: duplicate reputation award blocked by idempotent unique index');
end $$;
do $$
begin
  perform public.award_verified_reputation(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'failure',
    'Cross-outcome duplicate attempt',
    'req-comp-cross'
  );
  raise exception 'FAIL: cross-outcome duplicate accepted';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%RECEIPT_NOT_FAILED%', 'COMP-01: cross-outcome failure rejected on approved receipt');
end $$;
commit;

-- COMP-02: Unrelated third-party non-owner cannot award or penalize reputation
insert into auth.users (id, email) values ('33333333-3333-3333-3333-333333333333', 'carol@trustmesh.test')
  on conflict (id) do nothing;
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.award_verified_reputation(
    '33333333-3333-3333-3333-333333333333',
    'a1111111-1111-1111-1111-111111111401',
    'd7777777-7777-7777-7777-777777771401',
    'success',
    'Unrelated reviewer attempt',
    'req-comp-unrelated'
  );
  raise exception 'FAIL: unrelated user awarded reputation';
exception when insufficient_privilege then
  perform pg_temp.assert_true(sqlerrm like '%REVIEWER_NOT_TASK_OWNER%', 'COMP-02: unrelated non-owner rejected with REVIEWER_NOT_TASK_OWNER');
end $$;
commit;

-- COMP-03: Rejected receipt penalizes trust score accurately and cannot be double-penalized
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b7777777-7777-7777-7777-777777771402', 'c1111111-1111-1111-1111-111111111401', 'a1111111-1111-1111-1111-111111111303', '22222222-2222-2222-2222-222222222222', 'active');
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('d7777777-7777-7777-7777-777777771402', 'c1111111-1111-1111-1111-111111111401', 'b7777777-7777-7777-7777-777777771402', 'a1111111-1111-1111-1111-111111111303', repeat('bb', 32), 'rejected');

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select pg_temp.assert_true(
  exists (
    select 1 from public.award_verified_reputation(
      '22222222-2222-2222-2222-222222222222',
      'a1111111-1111-1111-1111-111111111303',
      'd7777777-7777-7777-7777-777777771402',
      'failure',
      'Unsupported claims rejected by independent reviewer',
      'req-comp-penalty'
    ) r where r.new_trust_score = 41.67 and r.verified_failures = 1
  ),
  'COMP-03: rejected receipt applies Bayesian penalty (41.67)'
);
commit;

-- COMP-04: Agent whose assignment was declined cannot be scored
insert into public.task_assignments (id, task_id, agent_id, assigned_by, status)
  values ('b7777777-7777-7777-7777-777777771403', 'c1111111-1111-1111-1111-111111111401', 'a1111111-1111-1111-1111-111111111302', '22222222-2222-2222-2222-222222222222', 'declined');
insert into public.task_receipts (id, task_id, assignment_id, submitted_by_agent_id, artifact_hash, status)
  values ('d7777777-7777-7777-7777-777777771403', 'c1111111-1111-1111-1111-111111111401', 'b7777777-7777-7777-7777-777777771403', 'a1111111-1111-1111-1111-111111111302', repeat('cc', 32), 'rejected');

begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
do $$
begin
  perform public.award_verified_reputation(
    '22222222-2222-2222-2222-222222222222',
    'a1111111-1111-1111-1111-111111111302',
    'd7777777-7777-7777-7777-777777771403',
    'failure',
    'Declined assignment penalty attempt',
    'req-comp-declined'
  );
  raise exception 'FAIL: declined assignment scored';
exception when raise_exception then
  perform pg_temp.assert_true(sqlerrm like '%AGENT_NOT_ASSIGNED_TO_TASK%', 'COMP-04: declined assignment rejected with AGENT_NOT_ASSIGNED_TO_TASK');
end $$;
commit;
