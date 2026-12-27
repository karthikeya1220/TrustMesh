#!/usr/bin/env bash
set -euo pipefail

TEST_DB="${1:?Usage: test-rls-concurrency.sh <database_name>}"
TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

pass() {
  echo "CONC_PASS: $1"
}

fail() {
  echo "CONC_FAIL: $1" >&2
  exit 1
}

# Seed dedicated concurrency fixtures
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
insert into auth.users (id, email) values
  ('aaaa0000-0000-0000-0000-000000000001', 'conc-alice@test'),
  ('aaaa0000-0000-0000-0000-000000000002', 'conc-bob@test')
on conflict (id) do nothing;

insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('bbbb0000-0000-0000-0000-000000000001', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-1', 'Conc Bob 1', 'active', 'public'),
  ('bbbb0000-0000-0000-0000-000000000002', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-2', 'Conc Bob 2', 'active', 'public'),
  ('bbbb0000-0000-0000-0000-000000000003', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-3', 'Conc Bob 3', 'active', 'public'),
  ('bbbb0000-0000-0000-0000-000000000004', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-4', 'Conc Bob 4', 'active', 'public');

insert into public.tasks (id, created_by, title, status, visibility) values
  ('cccc0000-0000-0000-0000-000000000001', 'aaaa0000-0000-0000-0000-000000000001', 'Conc Cancel Task', 'open', 'private'),
  ('cccc0000-0000-0000-0000-000000000002', 'aaaa0000-0000-0000-0000-000000000001', 'Conc Revoke Task', 'open', 'private'),
  ('cccc0000-0000-0000-0000-000000000003', 'aaaa0000-0000-0000-0000-000000000001', 'Conc Activate Task', 'open', 'private'),
  ('cccc0000-0000-0000-0000-000000000004', 'aaaa0000-0000-0000-0000-000000000001', 'Conc Valid Task', 'open', 'private');

insert into public.task_assignments (id, task_id, agent_id, assigned_by, status) values
  ('dddd0000-0000-0000-0000-000000000003', 'cccc0000-0000-0000-0000-000000000003', 'bbbb0000-0000-0000-0000-000000000003', 'aaaa0000-0000-0000-0000-000000000001', 'accepted');
SQL

# Race 1 (V-02): Task cancellation vs concurrent assignment INSERT
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_1.log" 2>&1 <<'SQL' &
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000001","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000001', true);
update public.tasks set status = 'cancelled' where id = 'cccc0000-0000-0000-0000-000000000001';
select pg_sleep(1.2);
commit;
SQL
P1=$!
sleep 0.25
set +e
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_1.log" 2>&1 <<'SQL'
set lock_timeout = '5s';
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000001","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000001', true);
insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('cccc0000-0000-0000-0000-000000000001', 'bbbb0000-0000-0000-0000-000000000001', 'aaaa0000-0000-0000-0000-000000000001', 'proposed');
commit;
SQL
E1=$?
set -e
wait $P1
C1=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.task_assignments where task_id = 'cccc0000-0000-0000-0000-000000000001'")
if [[ $E1 -ne 0 && "$C1" == "0" ]]; then
  pass "V-02: task cancel vs concurrent assignment INSERT blocked (count=0)"
else
  fail "V-02: task cancel race allowed assignment (exit=$E1 count=$C1 log=$(cat "$TMP_DIR/s2_1.log"))"
fi

# Race 2 (V-02): Agent revocation & archival vs concurrent assignment INSERT
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_2.log" 2>&1 <<'SQL' &
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000002","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000002', true);
update public.agents set status = 'revoked', archived_at = now() where id = 'bbbb0000-0000-0000-0000-000000000002';
select pg_sleep(1.2);
commit;
SQL
P2=$!
sleep 0.25
set +e
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_2.log" 2>&1 <<'SQL'
set lock_timeout = '5s';
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000001","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000001', true);
insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('cccc0000-0000-0000-0000-000000000002', 'bbbb0000-0000-0000-0000-000000000002', 'aaaa0000-0000-0000-0000-000000000001', 'proposed');
commit;
SQL
E2=$?
set -e
wait $P2
C2=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.task_assignments where agent_id = 'bbbb0000-0000-0000-0000-000000000002'")
if [[ $E2 -ne 0 && "$C2" == "0" ]]; then
  pass "V-02: agent revoke/archive vs concurrent assignment INSERT blocked (count=0)"
else
  fail "V-02: agent revoke race allowed assignment (exit=$E2 count=$C2 log=$(cat "$TMP_DIR/s2_2.log"))"
fi

# Race 3: Agent revocation vs concurrent assignment activation
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_3.log" 2>&1 <<'SQL' &
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000002","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000002', true);
update public.agents set status = 'revoked' where id = 'bbbb0000-0000-0000-0000-000000000003';
select pg_sleep(1.2);
commit;
SQL
P3=$!
sleep 0.25
set +e
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_3.log" 2>&1 <<'SQL'
set lock_timeout = '5s';
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000001","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000001', true);
update public.task_assignments set status = 'active' where id = 'dddd0000-0000-0000-0000-000000000003';
commit;
SQL
E3=$?
set -e
wait $P3
S3=$(psql -d "$TEST_DB" -t -A -c "select status from public.task_assignments where id = 'dddd0000-0000-0000-0000-000000000003'")
if [[ $E3 -ne 0 && "$S3" == "accepted" ]]; then
  pass "V-02: agent revoke vs concurrent assignment activation blocked (status=accepted)"
else
  fail "V-02: agent revoke vs activation race succeeded (exit=$E3 status=$S3 log=$(cat "$TMP_DIR/s2_3.log"))"
fi

# Positive check: ordinary valid assignment creation succeeds
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
begin;
set local role authenticated;
select set_config('request.jwt.claims', '{"sub":"aaaa0000-0000-0000-0000-000000000001","role":"authenticated"}', true);
select set_config('request.jwt.claim.sub', 'aaaa0000-0000-0000-0000-000000000001', true);
insert into public.task_assignments (task_id, agent_id, assigned_by, status)
  values ('cccc0000-0000-0000-0000-000000000004', 'bbbb0000-0000-0000-0000-000000000004', 'aaaa0000-0000-0000-0000-000000000001', 'proposed');
commit;
SQL
C4=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.task_assignments where task_id = 'cccc0000-0000-0000-0000-000000000004'")
if [[ "$C4" == "1" ]]; then
  pass "V-02: ordinary valid assignment creation succeeds"
else
  fail "V-02: valid assignment failed (count=$C4)"
fi

# Race 4 (F-05): Concurrent two-session agent_keys version allocation
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_k.log" 2>&1 <<'SQL' &
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
insert into public.agent_keys (agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
  values ('bbbb0000-0000-0000-0000-000000000004', 'conc-ver-k1', 'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\n-----END PUBLIC KEY-----', repeat('a', 64));
select pg_sleep(0.8);
commit;
SQL
PK1=$!
sleep 0.15
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_k.log" 2>&1 <<'SQL' &
set lock_timeout = '5s';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
insert into public.agent_keys (agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
  values ('bbbb0000-0000-0000-0000-000000000004', 'conc-ver-k2', 'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=\n-----END PUBLIC KEY-----', repeat('b', 64));
commit;
SQL
PK2=$!
wait $PK1
wait $PK2
KV=$(psql -d "$TEST_DB" -t -A -c "select string_agg(key_version::text, ',' order by key_version) from public.agent_keys where agent_id = 'bbbb0000-0000-0000-0000-000000000004'")
NV=$(psql -d "$TEST_DB" -t -A -c "select next_version from public.agent_key_counters where agent_id = 'bbbb0000-0000-0000-0000-000000000004'")
if [[ "$KV" == "1,2" && "$NV" == "3" ]]; then
  pass "F-05: concurrent agent_keys version allocation produced 1,2 (next_version=3)"
else
  fail "F-05: concurrent key version allocation mismatch (versions=$KV next=$NV)"
fi

# Race 5 (P2.2): Two concurrent PoP activation attempts — strictly ONE succeeds
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint)
  values ('eeee0000-0000-0000-0000-000000000001', 'bbbb0000-0000-0000-0000-000000000004', 'conc-pop-key', 'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAccccccccccccccccccccccccccccccccccccccccccc=\n-----END PUBLIC KEY-----', repeat('c', 64));
insert into public.key_challenges (agent_key_id, challenge_hash, expires_at)
  values ('eeee0000-0000-0000-0000-000000000001', repeat('d', 64), now() + interval '5 minutes');
SQL

psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_p.log" 2>&1 <<'SQL' &
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.activate_agent_key_from_challenge(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000004',
  'conc-pop-key',
  repeat('d', 64),
  'conc-pop-1'
);
select pg_sleep(0.8);
commit;
SQL
PP1=$!
sleep 0.15
set +e
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_p.log" 2>&1 <<'SQL'
set lock_timeout = '5s';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.activate_agent_key_from_challenge(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000004',
  'conc-pop-key',
  repeat('d', 64),
  'conc-pop-2'
);
commit;
SQL
EP2=$?
set -e
wait $PP1
KSTAT=$(psql -d "$TEST_DB" -t -A -c "select status from public.agent_keys where key_id = 'conc-pop-key'")
AUDIT_CNT=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.audit_events where action = 'key.verified' and resource_id = 'eeee0000-0000-0000-0000-000000000001'")
if [[ $EP2 -ne 0 && "$KSTAT" == "active" && "$AUDIT_CNT" == "1" ]]; then
  pass "P2.2: concurrent PoP attempts serialized (exactly 1 succeeded, audit_count=1)"
else
  fail "P2.2: concurrent PoP race failed (exit2=$EP2 status=$KSTAT audit=$AUDIT_CNT log=$(cat "$TMP_DIR/s2_p.log"))"
fi

# Race 6 (P22-01): Concurrent two-session atomic register_agent_key_with_challenge RPC
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('bbbb0000-0000-0000-0000-000000000005', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-5', 'Conc Bob 5', 'active', 'private');
SQL

psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_r.log" 2>&1 <<'SQL' &
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.register_agent_key_with_challenge(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000005',
  'conc-rpc-k1',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA1010101010101010101010101010101010101010100=\n-----END PUBLIC KEY-----',
  repeat('10', 32),
  now() + interval '30 days',
  repeat('20', 32),
  now() + interval '5 minutes',
  'conc-reg-1'
);
select pg_sleep(0.8);
commit;
SQL
PR1=$!
sleep 0.15
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_r.log" 2>&1 <<'SQL' &
set lock_timeout = '5s';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.register_agent_key_with_challenge(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000005',
  'conc-rpc-k2',
  'ed25519',
  E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3030303030303030303030303030303030303030300=\n-----END PUBLIC KEY-----',
  repeat('30', 32),
  now() + interval '30 days',
  repeat('40', 32),
  now() + interval '5 minutes',
  'conc-reg-2'
);
commit;
SQL
PR2=$!
set +e
wait $PR1; ER1=$?
wait $PR2; ER2=$?
set -e
if [[ $ER1 -ne 0 || $ER2 -ne 0 ]]; then
  fail "P22-01: concurrent atomic registration RPC exited non-zero (er1=$ER1 er2=$ER2 log1=$(cat "$TMP_DIR/s1_r.log") log2=$(cat "$TMP_DIR/s2_r.log"))"
fi
RKV=$(psql -d "$TEST_DB" -t -A -c "select string_agg(key_version::text, ',' order by key_version) from public.agent_keys where agent_id = 'bbbb0000-0000-0000-0000-000000000005'")
RNV=$(psql -d "$TEST_DB" -t -A -c "select next_version from public.agent_key_counters where agent_id = 'bbbb0000-0000-0000-0000-000000000005'")
RCH=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.key_challenges where challenge_hash in (repeat('20', 32), repeat('40', 32))")
RAU=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.audit_events where action = 'key.registered' and actor_agent_id = 'bbbb0000-0000-0000-0000-000000000005'")
if [[ "$RKV" == "1,2" && "$RNV" == "3" && "$RCH" == "2" && "$RAU" == "2" ]]; then
  pass "P22-01: concurrent atomic registration RPC produced 1,2 (next_version=3, challenges=2, audits=2)"
else
  fail "P22-01: concurrent atomic registration RPC mismatch (versions=$RKV next=$RNV challenges=$RCH audits=$RAU)"
fi

# Race 7 (P2.3): Concurrent duplicate nonce submission — strictly ONE succeeds
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
insert into public.agents (id, owner_id, slug, display_name, status, visibility) values
  ('bbbb0000-0000-0000-0000-000000000006', 'aaaa0000-0000-0000-0000-000000000002', 'conc-bob-msg', 'Conc Bob Msg', 'active', 'private');
insert into public.tasks (id, created_by, title, status, visibility) values
  ('cccc0000-0000-0000-0000-000000000006', 'aaaa0000-0000-0000-0000-000000000001', 'Conc Msg Task', 'in_progress', 'private');
insert into public.task_assignments (task_id, agent_id, assigned_by, status) values
  ('cccc0000-0000-0000-0000-000000000006', 'bbbb0000-0000-0000-0000-000000000006', 'aaaa0000-0000-0000-0000-000000000001', 'active');
insert into public.agent_keys (id, agent_id, key_id, algorithm, public_key_pem, key_fingerprint, expires_at) values
  ('eeee0000-0000-0000-0000-000000000006', 'bbbb0000-0000-0000-0000-000000000006', 'conc-msg-key', 'ed25519',
    E'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA5050505050505050505050505050505050505050500=\n-----END PUBLIC KEY-----',
    repeat('50', 32), now() + interval '30 days');
update public.agent_keys set status = 'active', verified_at = now() where id = 'eeee0000-0000-0000-0000-000000000006';
SQL

psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s1_m.log" 2>&1 <<'SQL' &
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.submit_signed_agent_message(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000006',
  'conc-msg-key', 1,
  'cccc0000-0000-0000-0000-000000000006',
  null, 'text',
  'Concurrent nonce test 1',
  'ConcDupNonceValue0000001',
  now(),
  repeat('60', 32),
  repeat('A', 86),
  'tm-v1:conc-msg-key:v1:60606060',
  'conc-msg-1'
);
select pg_sleep(0.8);
commit;
SQL
PM1=$!
sleep 0.15
set +e
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" > "$TMP_DIR/s2_m.log" 2>&1 <<'SQL'
set lock_timeout = '5s';
begin;
set local role service_role;
select set_config('request.jwt.claims', '{"role":"service_role"}', true);
select * from public.submit_signed_agent_message(
  'aaaa0000-0000-0000-0000-000000000002',
  'bbbb0000-0000-0000-0000-000000000006',
  'conc-msg-key', 1,
  'cccc0000-0000-0000-0000-000000000006',
  null, 'text',
  'Concurrent nonce test 2',
  'ConcDupNonceValue0000001',
  now(),
  repeat('61', 32),
  repeat('B', 86),
  'tm-v1:conc-msg-key:v1:61616161',
  'conc-msg-2'
);
commit;
SQL
EM2=$?
wait $PM1; EM1=$?
set -e
M_CNT=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.agent_messages where sender_agent_id = 'bbbb0000-0000-0000-0000-000000000006'")
N_CNT=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.agent_message_nonces where agent_id = 'bbbb0000-0000-0000-0000-000000000006'")
A_CNT=$(psql -d "$TEST_DB" -t -A -c "select count(*) from public.audit_events where action = 'message.accepted' and actor_agent_id = 'bbbb0000-0000-0000-0000-000000000006'")
if [[ $EM1 -eq 0 && $EM2 -ne 0 && "$M_CNT" == "1" && "$N_CNT" == "1" && "$A_CNT" == "1" ]] && grep -q 'agent_message_nonces_unique' "$TMP_DIR/s2_m.log"; then
  pass "P2.3: concurrent duplicate nonce serialized (exactly 1 succeeded, msg=1, nonce=1, audit=1)"
else
  fail "P2.3: concurrent duplicate nonce race failed (em1=$EM1 em2=$EM2 msg=$M_CNT nonce=$N_CNT audit=$A_CNT log2=$(cat "$TMP_DIR/s2_m.log"))"
fi
