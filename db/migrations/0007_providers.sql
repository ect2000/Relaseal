-- Native repository connectors: GitLab, Bitbucket Cloud/Data Center, Azure DevOps,
-- Gitea/Forgejo and GitHub Enterprise Server through encrypted access tokens.

alter table relaseal.provider_connections drop constraint provider_connections_provider_check;
alter table relaseal.provider_connections add constraint provider_connections_provider_check
  check (provider in ('github','gitlab','bitbucket','bitbucket_dc','azure_devops','gitea'));

alter table relaseal.provider_connections drop constraint provider_connections_mode_check;
alter table relaseal.provider_connections add constraint provider_connections_mode_check
  check (mode in ('public','github_app','token'));

alter table relaseal.provider_connections
  add column base_url text check (base_url is null or base_url ~ '^https?://'),
  -- AES-256-GCM sealed with a key derived from APP_SECRET; never returned to clients.
  add column credentials_enc text,
  add column webhook_secret_enc text,
  add column last_verified_at timestamptz,
  add column last_error text,
  add constraint provider_connections_token_shape check (
    mode <> 'token' or status = 'removed'
    or (base_url is not null and credentials_enc is not null and webhook_secret_enc is not null)
  );

-- Webhook routing for token connections: (connection, repository external id).
create index repositories_connection_ext_idx on relaseal.repositories(connection_id, external_id);
-- Periodic sync scans for stale repositories.
create index repositories_sync_idx on relaseal.repositories(last_synced_at) where status = 'active';
