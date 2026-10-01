-- Repository discovery and bulk import, OAuth connections, managed webhooks.

-- OAuth connections store a sealed JSON {access, refresh, expiresAt, scope} in credentials_enc.
alter table relaseal.provider_connections drop constraint provider_connections_mode_check;
alter table relaseal.provider_connections add constraint provider_connections_mode_check
  check (mode in ('public','github_app','token','oauth'));
alter table relaseal.provider_connections drop constraint provider_connections_token_shape;
alter table relaseal.provider_connections add constraint provider_connections_token_shape check (
  mode not in ('token','oauth') or status = 'removed'
  or (base_url is not null and credentials_enc is not null and webhook_secret_enc is not null)
);

alter table relaseal.provider_connections
  -- Periodically list the repositories the connection can see.
  add column auto_discover boolean not null default true,
  -- Import newly discovered repositories without confirmation (one product each).
  add column auto_import boolean not null default false,
  -- Create and maintain webhooks on imported repositories (needs write access to hooks).
  add column manage_webhooks boolean not null default true,
  -- Optional comma-separated namespace prefixes (group/, workspace/, project/).
  add column discover_filter text check (discover_filter is null or char_length(discover_filter) <= 500),
  add column last_discovered_at timestamptz,
  add column discover_error text;

create table relaseal.discovered_repositories (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  connection_id uuid not null references relaseal.provider_connections(id),
  provider text not null,
  external_id text not null,
  owner text not null,
  name text not null,
  full_name text not null,
  html_url text,
  default_branch text,
  is_private boolean not null default false,
  -- pending: awaiting a decision; imported: tracked; ignored: dismissed; gone: no longer visible.
  status text not null default 'pending' check (status in ('pending','imported','ignored','gone')),
  repository_id uuid references relaseal.repositories(id),
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  decided_by uuid,
  decided_at timestamptz,
  unique (connection_id, external_id)
);
create index discovered_repositories_org_status_idx on relaseal.discovered_repositories(organization_id, status);

alter table relaseal.discovered_repositories enable row level security;
create policy tenant_isolation on relaseal.discovered_repositories
  using (organization_id = relaseal.current_org()) with check (organization_id = relaseal.current_org());
grant select, insert on relaseal.discovered_repositories to relaseal_app;
grant update (owner, name, full_name, html_url, default_branch, is_private, status, repository_id, last_seen_at, decided_by, decided_at)
  on relaseal.discovered_repositories to relaseal_app;
