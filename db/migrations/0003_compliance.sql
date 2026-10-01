-- Phase 2: product inventory, support lifecycle, compliance engine (framework-generic),
-- product risk register, technical file, incident cases, generic approvals, AI records.
-- Conventions as in 0001: tenant tables carry organization_id + RLS; history tables are
-- append-only; relaseal_app never deletes.

-- ───────────────────────── Product inventory ─────────────────────────

alter table relaseal.products
  add column intended_purpose text not null default '' check (char_length(intended_purpose) <= 4000),
  add column manufacturer_name text check (char_length(manufacturer_name) <= 200),
  add column manufacturer_address text check (char_length(manufacturer_address) <= 500),
  add column security_contact text check (char_length(security_contact) <= 320),
  add column cvd_policy_url text check (char_length(cvd_policy_url) <= 2048),
  add column markets text[] not null default '{}',
  add column distribution text[] not null default '{}',
  add column remote_data_processing boolean;

create table relaseal.product_variants (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  name text not null check (char_length(name) between 1 and 120),
  description text not null default '' check (char_length(description) <= 2000),
  hardware boolean not null default false,
  created_at timestamptz not null default now(),
  archived_at timestamptz,
  unique (product_id, name)
);

-- Support lifecycle (versioned; the latest row is current).
create table relaseal.support_policies (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  support_start date not null,
  support_end date not null,
  update_policy text not null check (char_length(update_policy) between 10 and 8000),
  rationale text not null default '' check (char_length(rationale) <= 8000),
  end_date_published boolean not null default false,
  release_rule text not null default 'all' check (release_rule in ('all','latest_minor_per_major','latest_only','explicit')),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  check (support_end >= support_start)
);
create index support_policies_product_idx on relaseal.support_policies(product_id, created_at desc);

alter table relaseal.releases
  add column support_end date,
  add column support_note text check (char_length(support_note) <= 1000);

-- ───────────────────────── Scope assistant ─────────────────────────

create table relaseal.scope_assessments (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  framework_id text not null,
  rules_version text not null,
  answers jsonb not null,
  outcome text not null check (outcome in ('LIKELY_RELEVANT','POTENTIALLY_RELEVANT','UNCLEAR','MANUAL_REVIEW_REQUIRED','LIKELY_NOT_RELEVANT')),
  findings jsonb not null,
  actor_user_id uuid not null,
  created_at timestamptz not null default now()
);
create index scope_assessments_product_idx on relaseal.scope_assessments(product_id, created_at desc);

-- ───────────────────────── Compliance engine (global catalogue) ─────────────────────────
-- Framework → Requirement ← Control → evidence rule. One control can satisfy requirements
-- in several frameworks; one piece of evidence can support several controls.

create table relaseal.frameworks (
  id text primary key,
  name text not null,
  version text not null,
  official_title text not null,
  official_url text not null,
  source_consulted date not null,
  created_at timestamptz not null default now()
);

create table relaseal.requirements (
  id text primary key,
  framework_id text not null references relaseal.frameworks(id),
  reference text not null,
  title text not null,
  description text not null,
  category text not null,
  official_url text not null,
  applies_from date,
  sort integer not null,
  applicability jsonb not null default '{}'
);
create index requirements_framework_idx on relaseal.requirements(framework_id, sort);

create table relaseal.controls (
  id text primary key,
  title text not null,
  description text not null,
  evidence_rule jsonb not null,
  freshness_days integer
);

create table relaseal.control_requirements (
  control_id text not null references relaseal.controls(id),
  requirement_id text not null references relaseal.requirements(id),
  primary key (control_id, requirement_id)
);

-- Per-product workflow state for each requirement. Statuses describe workflow, never
-- legal compliance.
create table relaseal.requirement_mappings (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  requirement_id text not null references relaseal.requirements(id),
  status text not null default 'NOT_ASSESSED'
    check (status in ('NOT_ASSESSED','IN_PROGRESS','EVIDENCE_AVAILABLE','REVIEW_REQUIRED','NOT_APPLICABLE_WITH_REASON')),
  owner_user_id uuid,
  notes text not null default '' check (char_length(notes) <= 8000),
  not_applicable_reason text check (char_length(not_applicable_reason) <= 4000),
  review_due date,
  updated_by uuid,
  updated_at timestamptz not null default now(),
  unique (product_id, requirement_id),
  check (status <> 'NOT_APPLICABLE_WITH_REASON' or coalesce(char_length(not_applicable_reason), 0) >= 10)
);

create table relaseal.requirement_mapping_events (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  mapping_id uuid not null references relaseal.requirement_mappings(id),
  snapshot jsonb not null,
  actor_user_id uuid not null,
  created_at timestamptz not null default now()
);
create index requirement_mapping_events_idx on relaseal.requirement_mapping_events(mapping_id, created_at desc);

-- ───────────────────────── Product risk register ─────────────────────────

create table relaseal.risks (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  key text not null,
  status text not null default 'draft' check (status in ('draft','in_review','approved','retired')),
  current_revision integer not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (product_id, key)
);

create table relaseal.risk_revisions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  risk_id uuid not null references relaseal.risks(id),
  revision integer not null,
  content jsonb not null,
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  unique (risk_id, revision)
);

-- ───────────────────────── Technical file ─────────────────────────

create table relaseal.technical_documents (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  framework_id text not null references relaseal.frameworks(id),
  title text not null,
  current_version integer not null default 0,
  created_at timestamptz not null default now(),
  unique (product_id, framework_id)
);

create table relaseal.technical_document_versions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  document_id uuid not null references relaseal.technical_documents(id),
  version integer not null,
  sections jsonb not null,
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  change_note text not null default '',
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  unique (document_id, version)
);

-- ───────────────────────── Incidents (Article 14 workflows) ─────────────────────────

create table relaseal.incidents (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  reference text not null,
  kind text not null check (kind in ('actively_exploited_vulnerability','severe_incident','vulnerability_case')),
  title text not null check (char_length(title) between 3 and 200),
  status text not null default 'open' check (status in ('open','reporting','monitoring','closed')),
  vulnerability_id text,
  aware_at timestamptz not null,
  corrective_measure_at timestamptz,
  notification_submitted_at timestamptz,
  summary text not null default '' check (char_length(summary) <= 8000),
  owner_user_id uuid,
  created_by uuid not null,
  created_at timestamptz not null default now(),
  unique (organization_id, reference)
);

create table relaseal.incident_releases (
  incident_id uuid not null references relaseal.incidents(id),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  added_by uuid,
  created_at timestamptz not null default now(),
  primary key (incident_id, release_id)
);

create table relaseal.incident_events (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  incident_id uuid not null references relaseal.incidents(id),
  kind text not null,
  body text not null default '' check (char_length(body) <= 8000),
  occurred_at timestamptz not null default now(),
  actor_user_id uuid,
  created_at timestamptz not null default now()
);
create index incident_events_idx on relaseal.incident_events(incident_id, occurred_at);

create table relaseal.incident_reports (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  incident_id uuid not null references relaseal.incidents(id),
  stage text not null check (stage in ('early_warning','notification','final_report','intermediate','user_notice')),
  revision integer not null,
  content jsonb not null,
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  unique (incident_id, stage, revision)
);

-- ───────────────────────── Generic human approvals ─────────────────────────
-- Approves an exact version (digest) of a subject: risk revision, technical document
-- version, incident report, scope assessment.

create table relaseal.decision_approvals (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  subject_type text not null check (subject_type in ('risk_revision','technical_document_version','incident_report','scope_assessment')),
  subject_id uuid not null,
  subject_digest text not null check (subject_digest ~ '^sha256:[0-9a-f]{64}$'),
  decision text not null check (decision in ('approved','rejected')),
  comment text not null default '' check (char_length(comment) <= 4000),
  actor_user_id uuid not null,
  actor_role text not null,
  created_at timestamptz not null default now()
);
create index decision_approvals_subject_idx on relaseal.decision_approvals(subject_type, subject_id, created_at desc);

-- ───────────────────────── AI records ─────────────────────────

create table relaseal.ai_analyses (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  purpose text not null,
  subject_type text,
  subject_id uuid,
  provider text not null,
  model text not null,
  prompt_digest text not null,
  input_refs jsonb not null default '[]',
  output text not null,
  citations jsonb not null default '[]',
  review_state text not null default 'draft' check (review_state in ('draft','accepted','rejected')),
  created_by uuid not null,
  created_at timestamptz not null default now(),
  reviewed_by uuid,
  reviewed_at timestamptz
);
create index ai_analyses_subject_idx on relaseal.ai_analyses(subject_type, subject_id, created_at desc);

-- ───────────────────────── Append-only, RLS, grants ─────────────────────────

create trigger support_policies_immutable before update or delete on relaseal.support_policies for each row execute function relaseal.forbid_mutation();
create trigger scope_assessments_immutable before update or delete on relaseal.scope_assessments for each row execute function relaseal.forbid_mutation();
create trigger requirement_mapping_events_immutable before update or delete on relaseal.requirement_mapping_events for each row execute function relaseal.forbid_mutation();
create trigger risk_revisions_immutable before update or delete on relaseal.risk_revisions for each row execute function relaseal.forbid_mutation();
create trigger technical_document_versions_immutable before update or delete on relaseal.technical_document_versions for each row execute function relaseal.forbid_mutation();
create trigger incident_events_immutable before update or delete on relaseal.incident_events for each row execute function relaseal.forbid_mutation();
create trigger incident_reports_immutable before update or delete on relaseal.incident_reports for each row execute function relaseal.forbid_mutation();
create trigger decision_approvals_immutable before update or delete on relaseal.decision_approvals for each row execute function relaseal.forbid_mutation();

do $$
declare t text;
begin
  foreach t in array array[
    'product_variants','support_policies','scope_assessments','requirement_mappings','requirement_mapping_events',
    'risks','risk_revisions','technical_documents','technical_document_versions','incidents','incident_releases',
    'incident_events','incident_reports','decision_approvals','ai_analyses'
  ] loop
    execute format('alter table relaseal.%I enable row level security', t);
    execute format(
      'create policy tenant_isolation on relaseal.%I using (organization_id = relaseal.current_org()) '
      'with check (organization_id = relaseal.current_org())', t);
    execute format('grant select, insert on relaseal.%I to relaseal_app', t);
  end loop;
  foreach t in array array['product_variants','requirement_mappings','risks','technical_documents','incidents'] loop
    execute format('grant update on relaseal.%I to relaseal_app', t);
  end loop;
end $$;

grant update (review_state, reviewed_by, reviewed_at) on relaseal.ai_analyses to relaseal_app;
grant select on relaseal.frameworks, relaseal.requirements, relaseal.controls, relaseal.control_requirements to relaseal_app;

do $$
declare r text;
begin
  foreach r in array array['anon','authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on all tables in schema relaseal from %I', r);
    end if;
  end loop;
end $$;

-- Release support columns are maintained by the application.
grant update (support_end, support_note) on relaseal.releases to relaseal_app;
-- Product-level evidence (documents not tied to one release) uses evidence.release_id = null.
create unique index evidence_active_product_uniq on relaseal.evidence(product_id, type, source, external_id)
  where status = 'active' and release_id is null;

-- Reviewers may unlink evidence they linked to a requirement (audited); all other
-- evidence links are permanent.
create or replace function relaseal.evidence_link_guard() returns trigger
language plpgsql as $$
begin
  if old.entity_type <> 'requirement_mapping' then
    raise exception 'relaseal: evidence links are permanent' using errcode = 'insufficient_privilege';
  end if;
  return old;
end $$;
create trigger evidence_links_guard before delete on relaseal.evidence_links for each row execute function relaseal.evidence_link_guard();
grant delete on relaseal.evidence_links to relaseal_app;
