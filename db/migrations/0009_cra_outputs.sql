-- CRA outputs: SRP submission records, coordinated vulnerability disclosure (CVD) with a
-- public intake, CSAF 2.0 security advisories, EU declarations of conformity.

-- ───────────────────────── SRP submissions (Art 14) ─────────────────────────

alter table relaseal.incidents add column srp_notification_id text check (char_length(srp_notification_id) <= 100);
grant update (srp_notification_id) on relaseal.incidents to relaseal_app;

create table relaseal.incident_submissions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  incident_id uuid not null references relaseal.incidents(id),
  stage text not null check (stage in ('early_warning','notification','final_report','intermediate','user_notice')),
  channel text not null default 'enisa_srp' check (channel in ('enisa_srp','csirt_direct','users')),
  -- The exact draft revision that was submitted (its digest is the evidence).
  report_id uuid references relaseal.incident_reports(id),
  report_digest text check (report_digest is null or report_digest ~ '^sha256:[0-9a-f]{64}$'),
  external_reference text check (char_length(external_reference) <= 100),
  submitted_at timestamptz not null,
  pec_invoked boolean not null default false,
  pec_reasons text not null default '' check (char_length(pec_reasons) <= 4000),
  note text not null default '' check (char_length(note) <= 4000),
  submitted_by uuid not null,
  created_at timestamptz not null default now()
);
create index incident_submissions_idx on relaseal.incident_submissions(incident_id, submitted_at);
create trigger incident_submissions_immutable before update or delete on relaseal.incident_submissions for each row execute function relaseal.forbid_mutation();

-- ───────────────────────── Coordinated vulnerability disclosure ─────────────────────────

create table relaseal.disclosure_policies (
  organization_id uuid primary key references relaseal.organizations(id) on delete cascade,
  published boolean not null default false,
  contact_email text check (char_length(contact_email) <= 320),
  contact_url text check (char_length(contact_url) <= 2048),
  encryption_url text check (char_length(encryption_url) <= 2048),
  -- Customer's own site, for the Canonical/Policy fields of security.txt.
  website_url text check (char_length(website_url) <= 2048),
  languages text not null default 'es, en' check (char_length(languages) <= 100),
  acknowledge_days integer not null default 5 check (acknowledge_days between 1 and 30),
  triage_days integer not null default 10 check (triage_days between 1 and 90),
  disclosure_days integer not null default 90 check (disclosure_days between 7 and 365),
  safe_harbor boolean not null default true,
  -- Accept reports through Relaseal's public form.
  intake_enabled boolean not null default true,
  extra_text_es text not null default '' check (char_length(extra_text_es) <= 8000),
  extra_text_en text not null default '' check (char_length(extra_text_en) <= 8000),
  updated_by uuid,
  updated_at timestamptz not null default now()
);

create table relaseal.vulnerability_reports (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid references relaseal.products(id),
  product_text text not null default '' check (char_length(product_text) <= 200),
  reporter_name text not null default '' check (char_length(reporter_name) <= 200),
  reporter_email text not null check (char_length(reporter_email) <= 320),
  title text not null check (char_length(title) between 3 and 200),
  description text not null check (char_length(description) between 10 and 20000),
  disclosure_consent boolean not null default false,
  status text not null default 'new' check (status in ('new','acknowledged','triaged','case_opened','rejected')),
  incident_id uuid references relaseal.incidents(id),
  source_ip_hash text,
  received_at timestamptz not null default now()
);
create index vulnerability_reports_org_idx on relaseal.vulnerability_reports(organization_id, received_at desc);

-- ───────────────────────── CSAF 2.0 security advisories ─────────────────────────

create table relaseal.security_advisories (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  tracking_id text not null check (tracking_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$'),
  title text not null check (char_length(title) between 3 and 200),
  status text not null default 'draft' check (status in ('draft','interim','final')),
  tlp text not null default 'WHITE' check (tlp in ('WHITE','GREEN','AMBER','RED')),
  vulnerability_ids text[] not null default '{}',
  release_ids uuid[] not null default '{}',
  summary text not null default '' check (char_length(summary) <= 8000),
  version integer not null default 0,
  initial_release_date timestamptz,
  current_release_date timestamptz,
  published boolean not null default false,
  created_by uuid not null,
  created_at timestamptz not null default now(),
  unique (organization_id, tracking_id)
);

create table relaseal.advisory_revisions (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  advisory_id uuid not null references relaseal.security_advisories(id),
  version integer not null,
  document jsonb not null,
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  change_summary text not null default '' check (char_length(change_summary) <= 1000),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  unique (advisory_id, version)
);
create trigger advisory_revisions_immutable before update or delete on relaseal.advisory_revisions for each row execute function relaseal.forbid_mutation();

-- ───────────────────────── EU declaration of conformity ─────────────────────────

create table relaseal.conformity_declarations (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  product_id uuid not null references relaseal.products(id),
  revision integer not null,
  content jsonb not null,
  digest text not null check (digest ~ '^sha256:[0-9a-f]{64}$'),
  actor_user_id uuid not null,
  created_at timestamptz not null default now(),
  unique (product_id, revision)
);
create trigger conformity_declarations_immutable before update or delete on relaseal.conformity_declarations for each row execute function relaseal.forbid_mutation();

alter table relaseal.decision_approvals drop constraint decision_approvals_subject_type_check;
alter table relaseal.decision_approvals add constraint decision_approvals_subject_type_check
  check (subject_type in ('risk_revision','technical_document_version','incident_report','scope_assessment','conformity_declaration','security_advisory'));

-- ───────────────────────── RLS and grants ─────────────────────────

do $$
declare t text;
begin
  foreach t in array array['incident_submissions','disclosure_policies','vulnerability_reports','security_advisories','advisory_revisions','conformity_declarations'] loop
    execute format('alter table relaseal.%I enable row level security', t);
    execute format(
      'create policy tenant_isolation on relaseal.%I using (organization_id = relaseal.current_org()) '
      'with check (organization_id = relaseal.current_org())', t);
    execute format('grant select, insert on relaseal.%I to relaseal_app', t);
  end loop;
end $$;
grant update (published, contact_email, contact_url, encryption_url, website_url, languages, acknowledge_days, triage_days, disclosure_days, safe_harbor, intake_enabled, extra_text_es, extra_text_en, updated_by, updated_at)
  on relaseal.disclosure_policies to relaseal_app;
grant update (status, incident_id, product_id) on relaseal.vulnerability_reports to relaseal_app;
grant update (title, status, tlp, vulnerability_ids, release_ids, summary, version, initial_release_date, current_release_date, published)
  on relaseal.security_advisories to relaseal_app;
