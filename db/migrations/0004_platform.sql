-- Phase 3 platform: API tokens, outbound events and signed webhook deliveries.

alter table relaseal.audit_events drop constraint audit_events_actor_type_check;
alter table relaseal.audit_events add constraint audit_events_actor_type_check
  check (actor_type in ('user','system','provider','api'));

-- API tokens are looked up by hash across organizations (system context), so no RLS;
-- only the auth module and settings (with org filter) touch this table.
create table relaseal.api_tokens (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  name text not null check (char_length(name) between 2 and 80),
  prefix text not null,
  token_hash text not null unique,
  scopes text[] not null check (scopes <@ array['read','write']),
  created_by uuid not null,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  expires_at timestamptz,
  revoked_at timestamptz
);
create index api_tokens_org_idx on relaseal.api_tokens(organization_id);

create table relaseal.webhook_endpoints (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  url text not null check (url ~ '^https://' and char_length(url) <= 2048),
  secret_enc text not null,
  events text[] not null,
  active boolean not null default true,
  created_by uuid not null,
  created_at timestamptz not null default now(),
  last_status integer,
  last_delivered_at timestamptz,
  consecutive_failures integer not null default 0
);

create table relaseal.outbound_events (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  type text not null,
  payload jsonb not null,
  dedupe_key text,
  created_at timestamptz not null default now()
);
create index outbound_events_org_idx on relaseal.outbound_events(organization_id, created_at desc);
create unique index outbound_events_dedupe_idx on relaseal.outbound_events(organization_id, dedupe_key) where dedupe_key is not null;

create table relaseal.webhook_deliveries_out (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  endpoint_id uuid not null references relaseal.webhook_endpoints(id),
  event_id uuid not null references relaseal.outbound_events(id),
  status text not null default 'pending' check (status in ('pending','delivered','failed')),
  attempts integer not null default 0,
  response_status integer,
  error text,
  created_at timestamptz not null default now(),
  delivered_at timestamptz,
  unique (endpoint_id, event_id)
);
create index webhook_deliveries_out_endpoint_idx on relaseal.webhook_deliveries_out(endpoint_id, created_at desc);

create trigger outbound_events_immutable before update or delete on relaseal.outbound_events for each row execute function relaseal.forbid_mutation();

do $$
declare t text;
begin
  foreach t in array array['webhook_endpoints','outbound_events','webhook_deliveries_out'] loop
    execute format('alter table relaseal.%I enable row level security', t);
    execute format(
      'create policy tenant_isolation on relaseal.%I using (organization_id = relaseal.current_org()) '
      'with check (organization_id = relaseal.current_org())', t);
    execute format('grant select, insert on relaseal.%I to relaseal_app', t);
  end loop;
end $$;
grant update (active, events, last_status, last_delivered_at, consecutive_failures) on relaseal.webhook_endpoints to relaseal_app;
grant update (status, attempts, response_status, error, delivered_at) on relaseal.webhook_deliveries_out to relaseal_app;

do $$
declare r text;
begin
  foreach r in array array['anon','authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on all tables in schema relaseal from %I', r);
    end if;
  end loop;
end $$;
