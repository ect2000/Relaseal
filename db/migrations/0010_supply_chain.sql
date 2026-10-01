-- Supply-chain evidence: OCI images and files registered from CI, and Sigstore bundles
-- (cosign signatures, in-toto/SLSA attestations) verified by Relaseal.

alter table relaseal.artifacts drop constraint artifacts_kind_check;
alter table relaseal.artifacts add constraint artifacts_kind_check check (kind in ('release_asset','workflow_artifact','manual','oci_image','ci_file'));

alter table relaseal.evidence drop constraint evidence_type_check;
alter table relaseal.evidence add constraint evidence_type_check check (type in (
  'SOURCE_SNAPSHOT','RELEASE_METADATA','CI_RUN','ARTIFACT','CHECK_RUN','SBOM',
  'VULNERABILITY_SCAN','VULNERABILITY_DECISION','RISK_REVIEW','APPROVAL','DOCUMENT','NOTE',
  'SIGNATURE','PROVENANCE'));

create table relaseal.artifact_attestations (
  id uuid primary key default gen_random_uuid(),
  organization_id uuid not null references relaseal.organizations(id) on delete cascade,
  release_id uuid not null references relaseal.releases(id),
  artifact_id uuid references relaseal.artifacts(id),
  kind text not null check (kind in ('signature','provenance','attestation')),
  predicate_type text check (char_length(predicate_type) <= 300),
  subjects jsonb not null default '[]',
  verified boolean not null,
  verification_error text check (char_length(verification_error) <= 1000),
  signer_identity text check (char_length(signer_identity) <= 500),
  signer_issuer text check (char_length(signer_issuer) <= 500),
  builder_id text check (char_length(builder_id) <= 500),
  source_repository text check (char_length(source_repository) <= 500),
  source_commit text check (source_commit is null or source_commit ~ '^[0-9a-f]{40}$'),
  commit_matches boolean,
  subject_matches boolean,
  bundle_sha256 text not null check (bundle_sha256 ~ '^[0-9a-f]{64}$'),
  bundle jsonb not null,
  origin text not null check (origin in ('api','registry','upload','provider')),
  created_by uuid,
  created_at timestamptz not null default now(),
  unique (release_id, bundle_sha256)
);
create index artifact_attestations_release_idx on relaseal.artifact_attestations(release_id);
create trigger artifact_attestations_immutable before update or delete on relaseal.artifact_attestations for each row execute function relaseal.forbid_mutation();

alter table relaseal.artifact_attestations enable row level security;
create policy tenant_isolation on relaseal.artifact_attestations
  using (organization_id = relaseal.current_org()) with check (organization_id = relaseal.current_org());
grant select, insert on relaseal.artifact_attestations to relaseal_app;
