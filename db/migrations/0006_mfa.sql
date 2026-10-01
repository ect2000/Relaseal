-- Multi-factor authentication (TOTP, RFC 6238) and an organization MFA policy.
alter table relaseal.users
  add column totp_secret_enc text,
  add column totp_pending_enc text,
  add column totp_enabled_at timestamptz,
  add column totp_last_step bigint,
  add column recovery_code_hashes text[] not null default '{}';

alter table relaseal.organizations
  add column require_mfa boolean not null default false;

-- Per-user notification preference (email digests of security events).
alter table relaseal.memberships
  add column notify_email boolean not null default true;
