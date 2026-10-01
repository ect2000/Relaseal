-- How a session was established (SSO sessions satisfy the organization MFA policy: the
-- identity provider is responsible for strong authentication), and SAML assertion replay
-- protection shared across serverless instances.

alter table relaseal.sessions add column auth_method text not null default 'password' check (auth_method in ('password','sso'));
alter table relaseal.sessions add column sso_organization_id uuid references relaseal.organizations(id) on delete cascade;

create table relaseal.sso_assertions (
  id text primary key check (char_length(id) <= 300),
  expires_at timestamptz not null
);
create index sso_assertions_expiry_idx on relaseal.sso_assertions(expires_at);
