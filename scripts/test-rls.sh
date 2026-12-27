#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DB="trustmesh_sec_test_$$"

cleanup() {
  dropdb --if-exists "$TEST_DB" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if ! command -v psql >/dev/null 2>&1 || ! command -v createdb >/dev/null 2>&1; then
  echo "ERROR: PostgreSQL CLI tools (psql, createdb) are required." >&2
  exit 1
fi

createdb "$TEST_DB"

# Minimal Supabase Auth schema & role stubs matching local Postgres 16
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q <<'SQL'
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'anon') then create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'authenticated') then create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'service_role') then create role service_role nologin bypassrls; end if;
end $$;
create schema auth;
create table auth.users (
  id uuid primary key,
  email text,
  raw_user_meta_data jsonb default '{}'::jsonb
);
create or replace function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid;
$$;
grant usage on schema auth to anon, authenticated, service_role;
grant execute on function auth.uid() to anon, authenticated, service_role;
SQL

# Apply all migrations in chronological forward-only order
for migration in "$ROOT_DIR"/supabase/migrations/*.sql; do
  psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q -f "$migration"
done

# Apply idempotent RLS verification seed
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -q -f "$ROOT_DIR/supabase/seed.sql"

# Execute live multi-user RLS, trigger, FK, and privilege test suite
psql -v ON_ERROR_STOP=1 -d "$TEST_DB" -f "$ROOT_DIR/tests/security/postgres-rls.sql"

# Execute live two-connection concurrency regression suite (V-02)
bash "$ROOT_DIR/scripts/test-rls-concurrency.sh" "$TEST_DB"
