-- Security hardening after the Phase 1 review (see docs/SECURITY.md).

-- 1. Job dedupe is per organization (one tenant cannot pre-empt another's job key).
drop index relaseal.jobs_dedupe_idx;
create unique index jobs_dedupe_idx on relaseal.jobs(organization_id, dedupe_key) where status in ('queued','running');

-- 2. Audit chain ordered by a per-organization sequence taken under a row lock, so
--    concurrent writers can never fork the chain.
create table relaseal.audit_heads (
  organization_id uuid primary key references relaseal.organizations(id) on delete cascade,
  seq bigint not null,
  hash text not null
);
alter table relaseal.audit_heads enable row level security;
create policy tenant_isolation on relaseal.audit_heads using (organization_id = relaseal.current_org())
  with check (organization_id = relaseal.current_org());
grant select, insert, update on relaseal.audit_heads to relaseal_app;

alter table relaseal.audit_events add column seq bigint;
alter table relaseal.audit_events disable trigger audit_events_immutable;
update relaseal.audit_events e set seq = s.rn
  from (select id, row_number() over (partition by organization_id order by id) as rn from relaseal.audit_events) s
  where s.id = e.id;
-- Pre-hardening chains were linked in lock order, which can differ from id order under
-- concurrency. Re-anchor existing rows in sequence order (content unchanged). Only
-- pre-production data existed when this migration was written (2026-10-01).
do $$
declare r record; prev text; cur uuid;
begin
  for r in select * from relaseal.audit_events order by organization_id, seq loop
    if cur is distinct from r.organization_id then prev := null; cur := r.organization_id; end if;
    update relaseal.audit_events set prev_hash = prev,
      hash = relaseal.audit_event_digest(prev, r.organization_id, r.actor_type, r.actor_id, r.action,
        r.entity_type, r.entity_id, r.metadata, r.created_at)
      where id = r.id returning hash into prev;
  end loop;
end $$;
alter table relaseal.audit_events enable trigger audit_events_immutable;
alter table relaseal.audit_events alter column seq set not null;
create unique index audit_events_seq_idx on relaseal.audit_events(organization_id, seq);
insert into relaseal.audit_heads (organization_id, seq, hash)
  select distinct on (organization_id) organization_id, seq, hash from relaseal.audit_events order by organization_id, seq desc;

create or replace function relaseal.audit_chain() returns trigger
language plpgsql as $$
declare head record;
begin
  insert into relaseal.audit_heads (organization_id, seq, hash) values (new.organization_id, 0, '')
    on conflict (organization_id) do nothing;
  select seq, hash into head from relaseal.audit_heads where organization_id = new.organization_id for update;
  new.seq := head.seq + 1;
  new.created_at := clock_timestamp();
  new.prev_hash := nullif(head.hash, '');
  new.hash := relaseal.audit_event_digest(new.prev_hash, new.organization_id, new.actor_type, new.actor_id,
    new.action, new.entity_type, new.entity_id, new.metadata, new.created_at);
  update relaseal.audit_heads set seq = new.seq, hash = new.hash where organization_id = new.organization_id;
  return new;
end $$;

create or replace function relaseal.verify_audit_chain(org uuid) returns bigint
language plpgsql stable as $$
declare r record; prev text := null; expected bigint := 1;
begin
  for r in select * from relaseal.audit_events where organization_id = org order by seq loop
    if r.seq <> expected or r.prev_hash is distinct from prev or r.hash <> relaseal.audit_event_digest(prev, r.organization_id,
      r.actor_type, r.actor_id, r.action, r.entity_type, r.entity_id, r.metadata, r.created_at) then
      return r.id;
    end if;
    prev := r.hash;
    expected := expected + 1;
  end loop;
  return null;
end $$;

-- 3. Narrow UPDATE privileges to the columns the application legitimately changes.
revoke update on relaseal.releases from relaseal_app;
grant update (commit_sha, last_collected_at, name, published_at, html_url, provider_release_id, is_prerelease)
  on relaseal.releases to relaseal_app;
revoke update on relaseal.sboms from relaseal_app;

-- 4. Superseded evidence can never become active again.
create or replace function relaseal.evidence_guard() returns trigger
language plpgsql as $$
begin
  if old.status = 'superseded' and new.status <> 'superseded' then
    raise exception 'relaseal: superseded evidence cannot be reactivated' using errcode = 'insufficient_privilege';
  end if;
  return new;
end $$;
create trigger evidence_status_guard before update on relaseal.evidence for each row execute function relaseal.evidence_guard();

-- 5. Invitations replace direct member insertion (consent; no account enumeration).
create table relaseal.invitations (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  email_normalized text not null check (char_length(email_normalized) between 3 and 254),
  role text not null check (role in ('OWNER','ADMIN','ENGINEER','SECURITY','VIEWER')),
  invited_by uuid not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '14 days',
  accepted_at timestamptz,
  revoked_at timestamptz
);
create unique index invitations_open_idx on relaseal.invitations(organization_id, email_normalized)
  where accepted_at is null and revoked_at is null;
create index invitations_email_idx on relaseal.invitations(email_normalized) where accepted_at is null and revoked_at is null;
