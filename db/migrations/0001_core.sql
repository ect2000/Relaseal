-- Relaseal core schema: identity, tenancy, Product Evidence Graph (Phase 1).
-- Conventions:
--   * Everything lives in schema `relaseal` (not exposed by Supabase PostgREST).
--   * Tenant tables carry organization_id and are protected by RLS keyed on
--     the transaction-local setting app.org_id. The application executes tenant
--     work as role relaseal_app (SET LOCAL ROLE), which never bypasses RLS.
--   * Historical records (decisions, approvals, risk reviews, passport records,
--     audit events) are append-only, enforced by trigger for every role.
--   * relaseal_app has no DELETE privilege on tenant data. Evidence can only be
--     superseded, never rewritten (column-level UPDATE grant).

create schema if not exists relaseal;

do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'relaseal_app') then
    create role relaseal_app nologin;
  end if;
end $$;

-- The connecting (owner) role must be able to SET ROLE relaseal_app.
do $$
begin
  execute format('grant relaseal_app to %I', current_user);
exception when others then
  raise notice 'grant relaseal_app to current_user skipped: %', sqlerrm;
end $$;

grant usage on schema relaseal to relaseal_app;

create or replace function relaseal.current_org() returns uuid
language sql stable as $$
  select nullif(current_setting('app.org_id', true), '')::uuid
$$;

create or replace function relaseal.forbid_mutation() returns trigger
language plpgsql as $$
begin
  raise exception 'relaseal: % on %.% is not permitted (append-only record)',
    tg_op, tg_table_schema, tg_table_name
    using errcode = 'insufficient_privilege';
end $$;

-- ───────────────────────── Identity (system context only) ─────────────────────────

create table relaseal.organizations (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$'),
  name text not null check (char_length(name) between 2 and 120),
  created_at timestamptz not null default now()
);

create table relaseal.users (
  id uuid primary key default gen_random_uuid(),
  email text not null check (char_length(email) between 3 and 254),
  email_normalized text not null unique,
  name text not null check (char_length(name) between 1 and 120),
  password_hash text not null,
  created_at timestamptz not null default now(),
  disabled_at timestamptz
);

create table relaseal.sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references relaseal.users(id) on delete cascade,
  token_hash text not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen_at timestamptz not null default now(),
  user_agent text
);
create index sessions_user_idx on relaseal.sessions(user_id);
create index sessions_expiry_idx on relaseal.sessions(expires_at);

create table relaseal.auth_rate_limits (
  key text primary key,
  count integer not null,
  window_start timestamptz not null
);

create table relaseal.memberships (
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  user_id uuid not null references relaseal.users(id) on delete cascade,
  role text not null check (role in ('OWNER','ADMIN','ENGINEER','SECURITY','VIEWER')),
  created_at timestamptz not null default now(),
  primary key (organization_id, user_id)
);
create index memberships_user_idx on relaseal.memberships(user_id);

-- ───────────────────────── Products & providers ─────────────────────────

create table relaseal.products (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  slug text not null check (slug ~ '^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$'),
  name text not null check (char_length(name) between 1 and 120),
  description text not null default '' check (char_length(description) <= 2000),
  product_type text not null default 'software'
    check (product_type in ('software','desktop','self_hosted','sdk','mobile','firmware','connected_device','other')),
  required_evidence text[] not null default array[
    'source','build','artifact_hash','sbom','vulnerability_snapshot',
    'vulnerability_review','security_tests','risk_review','approval'
  ],
  created_by uuid,
  created_at timestamptz not null default now(),
  archived_at timestamptz,
  unique (organization_id, slug)
);

create table relaseal.provider_connections (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  provider text not null check (provider in ('github')),
  mode text not null check (mode in ('public','github_app')),
  display_name text not null,
  external_account text,
  installation_id bigint,
  status text not null default 'active' check (status in ('active','suspended','removed')),
  created_by uuid,
  created_at timestamptz not null default now()
);
create unique index provider_connections_installation_uniq
  on relaseal.provider_connections(provider, installation_id) where installation_id is not null;
create index provider_connections_org_idx on relaseal.provider_connections(organization_id);

create table relaseal.repositories (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  connection_id uuid not null references relaseal.provider_connections(id),
  provider text not null,
  external_id text not null,
  owner text not null,
  name text not null,
  full_name text not null,
  default_branch text,
  html_url text,
  is_private boolean not null default false,
  status text not null default 'active' check (status in ('active','disconnected')),
  last_synced_at timestamptz,
  sync_error text,
  metadata jsonb not null default '{}',
  created_at timestamptz not null default now(),
  unique (product_id, provider, external_id)
);
create index repositories_provider_ext_idx on relaseal.repositories(provider, external_id);
create index repositories_org_idx on relaseal.repositories(organization_id);

-- ───────────────────────── Releases & build evidence ─────────────────────────

create table relaseal.releases (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  repository_id uuid references relaseal.repositories(id),
  version text not null check (char_length(version) between 1 and 128),
  tag_name text,
  name text,
  provider_release_id text,
  commit_sha text check (commit_sha is null or commit_sha ~ '^[0-9a-f]{40}$'),
  published_at timestamptz,
  is_prerelease boolean not null default false,
  source text not null check (source in ('provider','manual')),
  html_url text,
  created_by uuid,
  discovered_at timestamptz not null default now(),
  last_collected_at timestamptz,
  unique (product_id, version)
);
create index releases_product_published_idx on relaseal.releases(product_id, published_at desc nulls last);
create index releases_org_idx on relaseal.releases(organization_id, discovered_at desc);

create table relaseal.builds (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  provider text not null,
  external_id text not null,
  name text not null,
  run_number integer,
  event text,
  status text not null,
  conclusion text,
  head_sha text,
  html_url text,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (release_id, provider, external_id)
);

create table relaseal.artifacts (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  build_id uuid references relaseal.builds(id),
  provider text not null,
  external_id text not null,
  name text not null,
  kind text not null check (kind in ('release_asset','workflow_artifact','manual')),
  content_type text,
  size_bytes bigint,
  download_url text,
  created_at timestamptz not null default now(),
  unique (release_id, provider, external_id)
);

create table relaseal.artifact_hashes (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  artifact_id uuid not null references relaseal.artifacts(id),
  algorithm text not null check (algorithm in ('sha256','sha512')),
  value text not null check (value ~ '^[0-9a-f]{64}([0-9a-f]{64})?$'),
  source text not null check (source in ('provider_reported','computed','user_supplied')),
  recorded_at timestamptz not null default now(),
  unique (artifact_id, algorithm, source)
);

create table relaseal.check_runs (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  provider text not null,
  external_id text not null,
  name text not null,
  app_name text,
  category text not null check (category in ('security','test','build','other')),
  status text not null,
  conclusion text,
  html_url text,
  completed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (release_id, provider, external_id)
);

-- ───────────────────────── SBOM & components ─────────────────────────

create table relaseal.sboms (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  format text not null check (format in ('cyclonedx','spdx')),
  spec_version text,
  source text not null check (source in ('upload','release_asset')),
  source_ref text not null,
  raw_sha256 text not null check (raw_sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes integer not null,
  component_count integer not null default 0,
  tool text,
  document_serial text,
  status text not null default 'pending' check (status in ('pending','parsed','failed')),
  error text,
  warnings jsonb not null default '[]',
  created_by uuid,
  created_at timestamptz not null default now(),
  unique (release_id, raw_sha256)
);
create index sboms_release_idx on relaseal.sboms(release_id, created_at desc);

create table relaseal.sbom_documents (
  sbom_id uuid primary key references relaseal.sboms(id),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  raw text not null
);

create table relaseal.components (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  identity text not null,
  ecosystem text not null,
  namespace text,
  name text not null,
  unique (organization_id, identity)
);
create index components_name_idx on relaseal.components(organization_id, lower(name));

create table relaseal.component_versions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  component_id uuid not null references relaseal.components(id),
  version text not null default '',
  purl text,
  unique (component_id, version)
);

create table relaseal.sbom_components (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  sbom_id uuid not null references relaseal.sboms(id),
  component_version_id uuid not null references relaseal.component_versions(id),
  bom_ref text,
  licenses text[] not null default '{}',
  scope text,
  supplier text,
  hashes jsonb not null default '{}'
);
create index sbom_components_sbom_idx on relaseal.sbom_components(sbom_id);
create index sbom_components_cv_idx on relaseal.sbom_components(component_version_id);

-- ───────────────────────── Vulnerabilities, decisions (VEX) ─────────────────────────

-- Public advisory catalogue (OSV). Not tenant data: no organization_id, no RLS.
create table relaseal.vulnerabilities (
  id text primary key,
  aliases text[] not null default '{}',
  summary text,
  severity text not null default 'UNKNOWN' check (severity in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')),
  cvss_vector text,
  published_at timestamptz,
  modified_at timestamptz,
  source text not null default 'osv',
  reference_urls text[] not null default '{}',
  fetched_at timestamptz not null default now()
);
create index vulnerabilities_aliases_idx on relaseal.vulnerabilities using gin(aliases);

create table relaseal.vulnerability_scans (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  sbom_id uuid not null references relaseal.sboms(id),
  provider text not null,
  status text not null check (status in ('running','completed','failed')),
  components_queried integer not null default 0,
  findings integer not null default 0,
  error text,
  started_at timestamptz not null default now(),
  completed_at timestamptz
);
create index vulnerability_scans_release_idx on relaseal.vulnerability_scans(release_id, started_at desc);

create table relaseal.vulnerability_occurrences (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  component_version_id uuid not null references relaseal.component_versions(id),
  vulnerability_id text not null references relaseal.vulnerabilities(id),
  source text not null,
  first_scan_id uuid not null references relaseal.vulnerability_scans(id),
  last_scan_id uuid not null references relaseal.vulnerability_scans(id),
  first_detected_at timestamptz not null default now(),
  fixed_versions text[] not null default '{}',
  -- Denormalised current state; the history lives in vulnerability_decisions.
  status text not null default 'OPEN'
    check (status in ('OPEN','UNDER_REVIEW','AFFECTED','NOT_AFFECTED','FIXED','ACCEPTED_RISK')),
  status_updated_at timestamptz not null default now(),
  unique (release_id, component_version_id, vulnerability_id)
);
create index vulnerability_occurrences_vuln_idx on relaseal.vulnerability_occurrences(vulnerability_id);
create index vulnerability_occurrences_cv_idx on relaseal.vulnerability_occurrences(component_version_id);

create table relaseal.vulnerability_decisions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  occurrence_id uuid not null references relaseal.vulnerability_occurrences(id),
  previous_decision_id uuid references relaseal.vulnerability_decisions(id),
  status text not null check (status in ('UNDER_REVIEW','AFFECTED','NOT_AFFECTED','FIXED','ACCEPTED_RISK')),
  vex_status text not null check (vex_status in ('under_investigation','affected','not_affected','fixed')),
  justification text check (justification is null or justification in (
    'component_not_present','vulnerable_code_not_present','vulnerable_code_not_in_execute_path',
    'vulnerable_code_cannot_be_controlled_by_adversary','inline_mitigations_already_exist')),
  impact_statement text check (char_length(impact_statement) <= 4000),
  action_statement text check (char_length(action_statement) <= 4000),
  ticket_url text check (char_length(ticket_url) <= 2048),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  check (status <> 'NOT_AFFECTED' or (justification is not null and coalesce(impact_statement,'') <> ''))
);
create index vulnerability_decisions_occ_idx on relaseal.vulnerability_decisions(occurrence_id, created_at desc);

-- ───────────────────────── Governance ─────────────────────────

create table relaseal.risk_reviews (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  outcome text not null check (outcome in ('acceptable','acceptable_with_conditions','not_acceptable')),
  summary text not null check (char_length(summary) between 10 and 8000),
  residual_risks text not null default '' check (char_length(residual_risks) <= 8000),
  actor_user_id uuid not null,
  created_at timestamptz not null default now()
);
create index risk_reviews_release_idx on relaseal.risk_reviews(release_id, created_at desc);

create table relaseal.approvals (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  decision text not null check (decision in ('approved','revoked')),
  passport_digest text not null check (passport_digest ~ '^sha256:[0-9a-f]{64}$'),
  comment text not null default '' check (char_length(comment) <= 4000),
  actor_user_id uuid not null,
  actor_role text not null,
  created_at timestamptz not null default now()
);
create index approvals_release_idx on relaseal.approvals(release_id, created_at desc);

-- ───────────────────────── Evidence ledger ─────────────────────────

create table relaseal.evidence (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  release_id uuid references relaseal.releases(id),
  type text not null check (type in (
    'SOURCE_SNAPSHOT','RELEASE_METADATA','CI_RUN','ARTIFACT','CHECK_RUN','SBOM',
    'VULNERABILITY_SCAN','VULNERABILITY_DECISION','RISK_REVIEW','APPROVAL','DOCUMENT','NOTE')),
  title text not null,
  source text not null,
  source_type text not null,
  external_id text not null,
  source_url text,
  source_timestamp timestamptz,
  captured_at timestamptz not null default now(),
  captured_by uuid,
  content_hash text not null check (content_hash ~ '^sha256:[0-9a-f]{64}$'),
  normalized jsonb not null,
  status text not null default 'active' check (status in ('active','superseded')),
  superseded_by uuid references relaseal.evidence(id)
);
create unique index evidence_active_uniq on relaseal.evidence(release_id, type, source, external_id)
  where status = 'active';
create index evidence_release_idx on relaseal.evidence(release_id, captured_at);
create index evidence_product_idx on relaseal.evidence(product_id, captured_at desc);

create table relaseal.evidence_links (
  evidence_id uuid not null references relaseal.evidence(id),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  entity_type text not null,
  entity_id uuid not null,
  primary key (evidence_id, entity_type, entity_id)
);
create index evidence_links_entity_idx on relaseal.evidence_links(entity_type, entity_id);

create table relaseal.passport_records (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  kind text not null check (kind in ('export','approval')),
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  document jsonb not null,
  created_by uuid not null,
  created_at timestamptz not null default now()
);
create index passport_records_release_idx on relaseal.passport_records(release_id, created_at desc);

-- ───────────────────────── Audit (hash-chained, append-only) ─────────────────────────

create table relaseal.audit_events (
  id bigint generated always as identity primary key,
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  actor_type text not null check (actor_type in ('user','system','provider')),
  actor_id text,
  action text not null,
  entity_type text not null,
  entity_id text,
  metadata jsonb not null default '{}',
  created_at timestamptz not null default clock_timestamp(),
  prev_hash text,
  hash text not null default ''
);
create index audit_events_org_idx on relaseal.audit_events(organization_id, id desc);
create index audit_events_entity_idx on relaseal.audit_events(organization_id, entity_type, entity_id);

create or replace function relaseal.audit_event_digest(
  prev text, org uuid, actor_type text, actor_id text, action text,
  entity_type text, entity_id text, metadata jsonb, created_at timestamptz
) returns text language sql immutable as $$
  select encode(sha256(convert_to(
    coalesce(prev, '') || '|' || org::text || '|' || actor_type || '|' || coalesce(actor_id, '') || '|' ||
    action || '|' || entity_type || '|' || coalesce(entity_id, '') || '|' || metadata::text || '|' ||
    ((extract(epoch from created_at) * 1000000)::bigint)::text, 'UTF8')), 'hex')
$$;

create or replace function relaseal.audit_chain() returns trigger
language plpgsql as $$
declare last text;
begin
  perform pg_advisory_xact_lock(hashtextextended('relaseal.audit:' || new.organization_id::text, 0));
  select hash into last from relaseal.audit_events
    where organization_id = new.organization_id order by id desc limit 1;
  new.created_at := clock_timestamp();
  new.prev_hash := last;
  new.hash := relaseal.audit_event_digest(last, new.organization_id, new.actor_type, new.actor_id,
    new.action, new.entity_type, new.entity_id, new.metadata, new.created_at);
  return new;
end $$;

create trigger audit_events_chain before insert on relaseal.audit_events
  for each row execute function relaseal.audit_chain();

-- Returns the id of the first event whose hash does not verify, or null if intact.
create or replace function relaseal.verify_audit_chain(org uuid) returns bigint
language plpgsql stable as $$
declare r record; prev text := null;
begin
  for r in select * from relaseal.audit_events where organization_id = org order by id loop
    if r.prev_hash is distinct from prev or r.hash <> relaseal.audit_event_digest(prev, r.organization_id,
      r.actor_type, r.actor_id, r.action, r.entity_type, r.entity_id, r.metadata, r.created_at) then
      return r.id;
    end if;
    prev := r.hash;
  end loop;
  return null;
end $$;

-- ───────────────────────── Jobs & webhooks ─────────────────────────

create table relaseal.jobs (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  kind text not null,
  payload jsonb not null default '{}',
  status text not null default 'queued' check (status in ('queued','running','succeeded','failed')),
  attempts integer not null default 0,
  max_attempts integer not null default 5,
  run_after timestamptz not null default now(),
  locked_until timestamptz,
  last_error text,
  dedupe_key text,
  created_at timestamptz not null default now(),
  finished_at timestamptz
);
create index jobs_ready_idx on relaseal.jobs(run_after) where status in ('queued','running');
create unique index jobs_dedupe_idx on relaseal.jobs(dedupe_key) where status in ('queued','running');
create index jobs_org_idx on relaseal.jobs(organization_id, created_at desc);

create table relaseal.webhook_deliveries (
  delivery_id text primary key,
  provider text not null,
  event text not null,
  received_at timestamptz not null default now(),
  status text not null check (status in ('accepted','ignored','failed')),
  detail text
);

-- ───────────────────────── Append-only enforcement ─────────────────────────

create trigger vulnerability_decisions_immutable before update or delete on relaseal.vulnerability_decisions
  for each row execute function relaseal.forbid_mutation();
create trigger risk_reviews_immutable before update or delete on relaseal.risk_reviews
  for each row execute function relaseal.forbid_mutation();
create trigger approvals_immutable before update or delete on relaseal.approvals
  for each row execute function relaseal.forbid_mutation();
create trigger passport_records_immutable before update or delete on relaseal.passport_records
  for each row execute function relaseal.forbid_mutation();
create trigger audit_events_immutable before update or delete on relaseal.audit_events
  for each row execute function relaseal.forbid_mutation();

-- ───────────────────────── RLS & grants ─────────────────────────

do $$
declare t text;
begin
  foreach t in array array[
    'products','provider_connections','repositories','releases','builds','artifacts','artifact_hashes',
    'check_runs','sboms','sbom_documents','components','component_versions','sbom_components',
    'vulnerability_scans','vulnerability_occurrences','vulnerability_decisions','risk_reviews',
    'approvals','evidence','evidence_links','passport_records','audit_events','jobs'
  ] loop
    execute format('alter table relaseal.%I enable row level security', t);
    execute format(
      'create policy tenant_isolation on relaseal.%I using (organization_id = relaseal.current_org()) '
      'with check (organization_id = relaseal.current_org())', t);
    execute format('grant select, insert on relaseal.%I to relaseal_app', t);
  end loop;

  -- Mutable operational records (no DELETE anywhere).
  foreach t in array array[
    'products','provider_connections','repositories','releases','builds','artifacts','check_runs',
    'sboms','vulnerability_scans','vulnerability_occurrences','jobs'
  ] loop
    execute format('grant update on relaseal.%I to relaseal_app', t);
  end loop;
end $$;

-- Evidence is superseded, never edited.
grant update (status, superseded_by) on relaseal.evidence to relaseal_app;
-- Public advisory catalogue.
grant select, insert, update on relaseal.vulnerabilities to relaseal_app;
grant execute on function relaseal.current_org() to relaseal_app;
grant execute on function relaseal.verify_audit_chain(uuid) to relaseal_app;
grant usage on all sequences in schema relaseal to relaseal_app;

-- Supabase: make sure the Data API roles can never reach this schema.
do $$
declare r text;
begin
  foreach r in array array['anon','authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on schema relaseal from %I', r);
      execute format('revoke all on all tables in schema relaseal from %I', r);
    end if;
  end loop;
end $$;
