-- Enterprise: SSO (OIDC / SAML) with verified domains and SCIM provisioning, billing
-- (Stripe), customer share links (trust center), issue-tracker links (Jira / Linear).

-- ───────────────────────── SSO ─────────────────────────

create table relaseal.sso_connections (
  organization_id uuid primary key references relaseal.organizations(id) on delete cascade,
  protocol text not null check (protocol in ('oidc','saml')),
  enabled boolean not null default false,
  -- OIDC
  issuer text check (char_length(issuer) <= 500),
  client_id text check (char_length(client_id) <= 500),
  client_secret_enc text,
  -- SAML
  idp_entry_point text check (char_length(idp_entry_point) <= 2000),
  idp_issuer text check (char_length(idp_issuer) <= 500),
  idp_certificate text check (char_length(idp_certificate) <= 20000),
  -- Policy
  enforce boolean not null default false,
  jit_provisioning boolean not null default true,
  default_role text not null default 'VIEWER' check (default_role in ('ADMIN','ENGINEER','SECURITY','VIEWER')),
  updated_by uuid,
  updated_at timestamptz not null default now()
);

-- Email domains an organization proved it controls (DNS TXT). SSO only signs in users of these domains.
create table relaseal.sso_domains (
  domain text primary key check (domain ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  verification_token text not null,
  verified_at timestamptz,
  created_at timestamptz not null default now()
);
create index sso_domains_org_idx on relaseal.sso_domains(organization_id);

create table relaseal.scim_tokens (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  token_hash text not null unique,
  prefix text not null,
  created_by uuid,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);

-- SCIM identity of a provisioned member (externalId from the IdP).
create table relaseal.scim_identities (
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  user_id uuid not null references relaseal.users(id) on delete cascade,
  external_id text check (char_length(external_id) <= 300),
  active boolean not null default true,
  updated_at timestamptz not null default now(),
  primary key (organization_id, user_id)
);

alter table relaseal.users add column auth_source text not null default 'password' check (auth_source in ('password','sso'));

-- ───────────────────────── Billing ─────────────────────────

create table relaseal.subscriptions (
  organization_id uuid primary key references relaseal.organizations(id) on delete cascade,
  plan text not null default 'trial' check (plan in ('trial','team','business','enterprise','free')),
  status text not null default 'trialing' check (status in ('trialing','active','past_due','canceled','incomplete')),
  trial_ends_at timestamptz,
  current_period_end timestamptz,
  stripe_customer_id text,
  stripe_subscription_id text,
  updated_at timestamptz not null default now()
);

create table relaseal.billing_events (
  event_id text primary key,
  type text not null,
  received_at timestamptz not null default now()
);

-- ───────────────────────── Share links (trust center) ─────────────────────────

create table relaseal.share_links (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  release_id uuid references relaseal.releases(id),
  token_hash text not null unique,
  label text not null check (char_length(label) between 1 and 120),
  include_sbom boolean not null default true,
  include_vex boolean not null default true,
  include_declaration boolean not null default true,
  expires_at timestamptz,
  revoked_at timestamptz,
  views integer not null default 0,
  last_viewed_at timestamptz,
  created_by uuid not null,
  created_at timestamptz not null default now()
);
create index share_links_org_idx on relaseal.share_links(organization_id, created_at desc);

-- ───────────────────────── Issue trackers ─────────────────────────

create table relaseal.tracker_connections (
  organization_id uuid primary key references relaseal.organizations(id) on delete cascade,
  provider text not null check (provider in ('jira','linear')),
  base_url text check (base_url is null or base_url ~ '^https://'),
  project_key text check (char_length(project_key) <= 100),
  credentials_enc text not null,
  auto_create_severity text check (auto_create_severity in ('CRITICAL','HIGH')),
  updated_by uuid,
  updated_at timestamptz not null default now()
);

create table relaseal.issue_links (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  entity_type text not null check (entity_type in ('vulnerability_occurrence','risk','incident')),
  entity_id uuid not null,
  provider text not null check (provider in ('jira','linear')),
  issue_key text not null check (char_length(issue_key) <= 100),
  issue_id text not null check (char_length(issue_id) <= 100),
  url text not null check (char_length(url) <= 2000),
  status text check (char_length(status) <= 100),
  status_category text check (status_category in ('todo','in_progress','done')),
  synced_at timestamptz,
  created_by uuid,
  created_at timestamptz not null default now(),
  unique (entity_type, entity_id, provider)
);
create index issue_links_sync_idx on relaseal.issue_links(organization_id, synced_at);

-- ───────────────────────── RLS and grants ─────────────────────────

do $$
declare t text;
begin
  foreach t in array array['sso_connections','sso_domains','scim_tokens','scim_identities','subscriptions','share_links','tracker_connections','issue_links'] loop
    execute format('alter table relaseal.%I enable row level security', t);
    execute format(
      'create policy tenant_isolation on relaseal.%I using (organization_id = relaseal.current_org()) '
      'with check (organization_id = relaseal.current_org())', t);
    execute format('grant select, insert on relaseal.%I to relaseal_app', t);
  end loop;
end $$;
grant update on relaseal.sso_connections to relaseal_app;
grant update (verified_at) on relaseal.sso_domains to relaseal_app;
grant delete on relaseal.sso_domains to relaseal_app;
grant update (last_used_at, revoked_at) on relaseal.scim_tokens to relaseal_app;
grant update (external_id, active, updated_at) on relaseal.scim_identities to relaseal_app;
grant update (plan, status, trial_ends_at, current_period_end, stripe_customer_id, stripe_subscription_id, updated_at) on relaseal.subscriptions to relaseal_app;
grant update (revoked_at, views, last_viewed_at) on relaseal.share_links to relaseal_app;
grant update on relaseal.tracker_connections to relaseal_app;
grant delete on relaseal.tracker_connections to relaseal_app;
grant update (status, status_category, synced_at) on relaseal.issue_links to relaseal_app;
