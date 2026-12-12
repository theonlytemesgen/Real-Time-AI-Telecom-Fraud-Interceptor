-- FraudX admin console: authorization is based only on trusted app_metadata claims.
-- Never use user_metadata for authorization; users can edit it themselves.
create table if not exists public.admin_audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid not null references auth.users(id) on delete restrict,
  action text not null check (char_length(action) between 1 and 80),
  target_type text not null check (char_length(target_type) between 1 and 40),
  target_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
alter table public.admin_audit_logs enable row level security;
revoke all on table public.admin_audit_logs from anon, authenticated;
grant select, insert on table public.admin_audit_logs to authenticated;
drop policy if exists "Admins read admin audit logs" on public.admin_audit_logs;
drop policy if exists "Admins write admin audit logs" on public.admin_audit_logs;
drop policy if exists "Admins read all fraud events" on public.fraud_events;
drop policy if exists "Admins read all scam reports" on public.scam_reports;
drop policy if exists "Admins moderate scam reports" on public.scam_reports;
drop policy if exists "Admins read all investigations" on public.investigations;
drop policy if exists "Admins read all fraud rules" on public.fraud_rules;
drop policy if exists "Admins read all blacklist entries" on public.blacklist_entries;

create policy "Admins read admin audit logs" on public.admin_audit_logs
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Admins write admin audit logs" on public.admin_audit_logs
for insert to authenticated with check (
  (select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
  and actor_id = (select auth.uid())
);
create policy "Admins read all fraud events" on public.fraud_events
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Admins read all scam reports" on public.scam_reports
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
grant update (status) on table public.scam_reports to authenticated;
create policy "Admins moderate scam reports" on public.scam_reports
for update to authenticated
using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
with check ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Admins read all investigations" on public.investigations
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Admins read all fraud rules" on public.fraud_rules
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create policy "Admins read all blacklist entries" on public.blacklist_entries
for select to authenticated using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');
create index if not exists admin_audit_logs_created_at_idx
on public.admin_audit_logs (created_at desc);
