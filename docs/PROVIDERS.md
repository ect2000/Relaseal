# Providers

Contracts: `src/server/providers/types.ts`. Contract tests: `tests/unit/providers.test.ts` (GitHub) and `tests/unit/connectors.test.ts` (all other providers, fixtures recorded from real APIs in `tests/fixtures/providers/`). Registry (metadata, repository-input parsing, factory): `src/server/providers/registry.ts`.

| Interface | Implemented | Planned |
| --- | --- | --- |
| `RepositoryProvider` (repo, releases, tag → commit, compare) | GitHub (+ Enterprise Server), GitLab, Bitbucket Cloud, Bitbucket Data Center, Azure DevOps, Gitea/Forgejo | — |
| `CIProvider` (runs + checks for a commit) | GitHub Actions + check runs, GitLab CI pipelines/jobs, Bitbucket Pipelines + commit statuses, Bitbucket DC build statuses, Azure Pipelines + commit statuses, Gitea/Forgejo Actions + commit statuses | Jenkins/CircleCI direct (today they report through commit statuses or the API) |
| `ArtifactProvider` (bounded download) | GitHub release assets, GitLab release links, Bitbucket Downloads, Gitea/Forgejo attachments | Artifactory, Nexus, S3, OCI registries |
| `VulnerabilityProvider` | OSV.dev | GitHub advisories via App, Snyk, Trivy/Grype result import, Dependency-Track |
| SBOM parsing | CycloneDX JSON 1.2–1.6, SPDX JSON 2.2–2.3 | CycloneDX XML, SPDX tag-value, SPDX 3.0 |
| Issue trackers | — (ticket URL on decisions) | Jira, Linear, GitHub/GitLab Issues |
| AI | interface only (`AI_PROVIDER=none`) | Anthropic, OpenAI behind one interface |

Adding a provider = implement the interface (usually by extending `HttpProvider` in `providers/base.ts`), map to normalized types, add it to `registry.ts` and `webhooks.ts`, add a `contract()` call with recorded fixtures, extend the `provider_connections.provider` check constraint. The domain and UI do not change.

## Token connectors (GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo, GitHub Enterprise)

Settings → Integrations → **Connect a code host**. An admin picks the provider, enters the server URL (pre-filled for SaaS) and a read-only access token. The token is verified against the provider **before** it is saved (`verify()`), then sealed with AES-256-GCM (`src/server/crypto.ts`, key derived from `APP_SECRET`) in `provider_connections.credentials_enc`. It is never selected for display or returned to the browser. Each connection gets its own webhook URL and secret (shown once; can be rotated).

| Provider | Server URL | Token | Repository input | Releases | CI / checks | Assets |
| --- | --- | --- | --- | --- | --- | --- |
| GitLab (`gitlab`) | `https://gitlab.com` or self-managed (path prefixes supported) | personal/group/project access token, `read_api` | `group/subgroup/project` or URL | Releases API; tags when a project has none | pipelines for the commit (builds); jobs of the 3 latest pipelines (checks: SAST, dependency scanning, …) | release links (`direct_asset_url`) |
| Bitbucket Cloud (`bitbucket`) | fixed | repository/project/workspace access token (Bearer), or `email:api_token` (Basic); Repositories read + Pipelines read | `workspace/repo` or URL | tags (newest first) | Pipelines for the commit; commit statuses (Pipelines, Jenkins, Bamboo, scanners) | Downloads whose file name contains the version |
| Bitbucket Data Center (`bitbucket_dc`) | your server | HTTP access token (Bearer) or `user:token` (Basic) | `PROJECT/repo`, `~user/repo`, browse or clone URL | tags (date = tag commit) | build-status API (`/rest/build-status/1.0/commits/{sha}`) | — (push via API) |
| Azure DevOps (`azure_devops`) | `https://dev.azure.com/{org}` or `https://server/{collection}` | PAT with Code (Read) + Build (Read), Basic `:PAT` | `project/repo` or `_git` URL | tags (annotated tags peeled to commits) | Azure Pipelines builds for the commit; commit statuses | — (push via API) |
| Gitea / Forgejo (`gitea`) | `https://codeberg.org` or your server | access token, `read:repository` + `read:user` | `owner/repo` or URL | Releases API | commit statuses; statuses that link to an Actions run are grouped into runs | release attachments |
| GitHub Enterprise Server (`github`, token mode) | your server (`/api/v3`) | fine-grained or classic token, read-only | `owner/repo` or URL | Releases API | Actions runs, check runs | release assets |

Live verification (`npx tsx scripts/smoke-providers.ts`, public repositories through the production SSRF-safe client): GitLab `gitlab-org/gitlab-runner`, Bitbucket Cloud `atlassianlabs/atlascode`, Codeberg `forgejo/forgejo` — repository, releases, tag → commit, CI, checks, assets and compare all resolve. **Bitbucket Data Center and Azure DevOps are implemented from the documented REST APIs and covered by contract tests on documented payload shapes, but have not been verified against a live instance**; verify on the first pilot.

Besides one-click import (below), the product page has *Browse repositories* and accepts a repository URL. Connecting a repository through any integration (GitHub App, token or OAuth) requires `org.manage`, because those repositories can be private.

## Discovery and one-click import

Every GitHub App, token and OAuth connection lists **all repositories it can see** (`listRepositories`, paginated up to 2,000; archived repositories skipped on GitHub) into `discovered_repositories`:

- Right after connecting (inline, up to ~20 s, then in the background), then every 6 hours from the cron (`connection.discover` jobs), or on demand with **Check now**.
- **Repositories** page (sidebar, with a badge for new ones; also an Overview banner and a `repositories.discovered` email/webhook event): select repositories and **Import selected**, **Import all N new**, or **Import** on a single row. Default: **one product per repository**, named after the repository (`group/name` when the name already exists); or choose an existing product to add them to it.
- **Ignore** hides a repository from the "New" list (restorable). Repositories that stop being visible become *no longer visible*; if they reappear they are *new* again. Repositories already tracked through the connection are shown as imported.
- Per connection (Settings → Integrations → *Discovery & webhooks*): pause discovery, **import new repositories automatically** (one product each), and limit discovery to namespaces, e.g. `acme/platform, acme/firmware` (prefix match on whole path segments).
- Importing requires `org.manage` (integrations can reach private code). Every import is audited.

## Automatic webhooks

When "Create webhooks automatically" is on (default), each imported repository gets a `repository.webhook` job that creates or updates **Relaseal's own webhook** (idempotent: matched by URL, updated in place, e.g. after the secret is rotated) — the customer never pastes URLs or secrets:

| Provider | What is created | Permission needed |
| --- | --- | --- |
| GitLab | project hook: tag push, releases, pipelines; secret token | `api` scope, Maintainer |
| Bitbucket Cloud | repository webhook: push, commit status created/updated; HMAC secret | Webhooks: Read and write, repository admin |
| Bitbucket Data Center | repository webhook: `repo:refs_changed`; HMAC secret | Repository admin |
| Azure DevOps | service-hook subscriptions: `git.push` per repository, one shared `build.complete` per project; `X-Relaseal-Token` header | Service hooks (Read & write), project administrator |
| Gitea / Forgejo | repository hook: create, release, status; HMAC secret | `write:repository`, repository admin |
| GitHub Enterprise | repository hook: release, create, workflow run, check suite; HMAC secret | `admin:repo_hook` / Webhooks: write |
| GitHub App (github.com) | not needed — the App delivers webhooks | — |

The state is shown per repository on the product page (`active`, or the exact permission that is missing). A read-only credential still works: Relaseal falls back to the 6-hourly sync and the manual webhook instructions. Webhooks require a public **https** `NEXT_PUBLIC_SITE_URL`. Disconnecting removes the webhooks Relaseal created (best effort) before wiping the credentials.

## One-click OAuth

With an OAuth app registered on the deployment, Settings → Integrations shows **Connect with GitLab / Bitbucket Cloud / Azure DevOps / Gitea**: the admin approves access in the code host and lands on the import list. Tokens are sealed like access tokens and **refreshed automatically** shortly before expiry (under a row lock, so concurrent jobs never spend a rotating refresh token twice). A revoked authorization is shown on the connection ("Reconnect"); reconnecting the same account updates the connection in place.

| Provider | Register at | Callback URL | Settings |
| --- | --- | --- | --- |
| GitLab (gitlab.com or one self-managed instance via `GITLAB_OAUTH_URL`) | User/Group settings → Applications (confidential) | `https://<host>/api/integrations/oauth/gitlab/callback` | scopes `read_api`, `read_user`, `api` (api is requested only when the admin opts into automatic webhooks) → `GITLAB_OAUTH_CLIENT_ID/SECRET` |
| Bitbucket Cloud | Workspace settings → OAuth consumers | `https://<host>/api/integrations/oauth/bitbucket/callback` | private consumer; permissions Account: Read, Repositories: Read, Pipelines: Read, Webhooks: Read and write → `BITBUCKET_OAUTH_CLIENT_ID/SECRET` |
| Azure DevOps (Services) | Microsoft Entra ID → App registrations (multi-tenant if customers use their own tenants) | `https://<host>/api/integrations/oauth/azure_devops/callback` (Web) | API permission *Azure DevOps → user_impersonation* (delegated); client secret → `AZURE_OAUTH_CLIENT_ID/SECRET`, optional `AZURE_OAUTH_TENANT` (default `organizations`). The admin enters the organization URL when connecting. |
| Gitea / Forgejo (Codeberg or one instance via `GITEA_OAUTH_URL`) | User settings → Applications → OAuth2 applications (confidential) | `https://<host>/api/integrations/oauth/gitea/callback` | → `GITEA_OAUTH_CLIENT_ID/SECRET` |

Flow security: PKCE (S256) where supported; the `state` is sealed (AES-GCM) and carries the organization, user, provider and PKCE verifier, expires after 10 minutes and must match an HttpOnly nonce cookie set when the flow started (so a callback link cannot be replayed in another browser); the admin's role is re-checked on return; the token's identity is verified against the provider before saving. Self-managed instances that are not configured as the OAuth app's host keep using access tokens.

**Not verified live:** the OAuth flows need registered apps; they are covered by unit/integration tests with simulated token endpoints and an E2E test up to the provider redirect. Register the apps and connect once per provider before relying on them.

### Webhooks

`POST /api/webhooks/{provider}/{connectionId}`. The connection id routes the delivery; only repositories connected **through that connection** can be affected. Body cap 5 MB; replay protection by delivery id (`webhook_deliveries`, keyed per connection; failed processing forgets the id so the provider's retry is accepted).

| Provider | Authentication | Events used | Delivery id |
| --- | --- | --- | --- |
| GitLab | `X-Gitlab-Token` = secret (constant-time) | Tag push, Release, Pipeline | `X-Gitlab-Event-UUID` |
| Bitbucket Cloud | `X-Hub-Signature: sha256=HMAC(secret, body)` | `repo:push` (tags), `repo:commit_status_updated/created` | `X-Request-UUID` |
| Bitbucket Data Center | `X-Hub-Signature: sha256=…` | `repo:refs_changed` (TAG, not DELETE) | `X-Request-Id` |
| Gitea / Forgejo | `X-Forgejo-Signature` / `X-Gitea-Signature` (hex HMAC), or `X-Hub-Signature-256` | Release (published), Create (tag), Status | `X-Forgejo-Delivery` / `X-Gitea-Delivery` |
| Azure DevOps (service hook) | header `X-Relaseal-Token: <secret>` or Basic auth with the secret as password | `git.push` (tags), `build.complete` | event `id` |
| GitHub Enterprise | `X-Hub-Signature-256` | Release, Create (tag), Workflow run, Check suite | `X-GitHub-Delivery` |

Effects: a new tag/release creates the release and queues evidence collection (30 s delay so CI and assets settle); CI completion re-collects releases at that commit. Deleted tags are ignored.

### Polling fallback

The cron (`/api/cron/jobs`) queues `repository.sync` for active repositories not synced for 6 hours (24 hours for unauthenticated public GitHub). On Vercel Hobby the cron runs daily; self-hosted deployments can call it as often as they like.

### Security notes

- Server URLs: https only, no credentials, query or fragment; private, loopback, link-local, CGNAT and internal names refused (`src/server/net/safe.ts`). Every request resolves DNS and checks **all** addresses at connect time, so DNS rebinding cannot reach internal services. Self-hosted installs whose Git server lives on a private network opt in with `ALLOW_PRIVATE_PROVIDER_HOSTS=true` (also allows `http://`).
- API requests are pinned to the connection's origin (`HttpProvider.request` refuses cross-origin URLs) and never follow redirects. Asset downloads follow at most 3 redirects and send credentials only to the provider's own origin, never to storage hosts.
- Repository coordinates are parsed per provider and each path segment is validated before being URL-encoded into API paths; URLs on a different host than the connection are rejected.
- Disconnecting wipes the sealed token and webhook secret, marks the connection's repositories disconnected and makes its webhook URL return 404. Captured evidence is kept.
- Rotating `APP_SECRET` makes stored tokens undecryptable: connections then report that the token must be re-entered.


## GitHub

Two modes per organization (`provider_connections.mode`):

1. **Public** — no credentials. Reads public repositories via the REST API (60 requests/hour per server IP, or more with an optional server-side `GITHUB_PUBLIC_TOKEN`). Initial discovery is capped at 5 releases to fit that budget; older releases can be added by tag.
2. **GitHub App** — required for private repositories and webhooks. Tokens are installation tokens minted per request from the app's private key (1 h lifetime, in-memory cache, never stored or sent to the browser).

### GitHub App configuration

| Setting | Value |
| --- | --- |
| Setup URL | `https://<host>/api/integrations/github/callback` |
| Request user authorization (OAuth) during installation | **On** (used once to prove the installing user can access the installation) |
| Webhook URL | `https://<host>/api/webhooks/github`, secret = `GITHUB_WEBHOOK_SECRET` |
| Events | Release, Workflow run (plus installation events, always delivered) |

Repository permissions (all **read-only**) and why:

| Permission | Why |
| --- | --- |
| Metadata | Mandatory; repository identity and default branch |
| Contents | Releases, release assets (artifacts, SBOM files), tags, commits, compare |
| Actions | Workflow runs for the release commit (build evidence) |
| Checks | Check runs for the release commit (security tests: CodeQL, Trivy, Semgrep…) |

Not requested: write of anything, administration, secrets, Dependabot alerts, code scanning alerts (can be added later, read-only, if customers want GitHub as vulnerability source), organization permissions.

### What is captured per release

| Evidence | API |
| --- | --- |
| Tag → commit (SOURCE_SNAPSHOT) | `GET /repos/{o}/{r}/commits/{tag}` |
| Release metadata, asset list, digests | `GET /repos/{o}/{r}/releases/tags/{tag}` (asset `digest` field) |
| CI runs (CI_RUN) | `GET /repos/{o}/{r}/actions/runs?head_sha=` |
| Checks (CHECK_RUN) | `GET /repos/{o}/{r}/commits/{sha}/check-runs` |
| Artifact SHA-256 | provider-reported digest; otherwise computed by streaming download (≤ 50 MB each, ≤ 200 MB per release) |
| SBOM | one release asset matching `*sbom*/*bom*/*.cdx*/*spdx*.json` (generic name > linux/amd64 > first), ≤ 50 MB |
| Commits between releases | `GET /repos/{o}/{r}/compare/{a}...{b}` (live on the Changes tab) |

### Security notes

- All API calls go to `https://api.github.com`; owner/repo are validated before being placed in paths.
- Asset downloads follow exactly one redirect, only to `*.githubusercontent.com`/`github.com` over HTTPS, without credentials; bodies are size-capped while streaming.
- Webhooks: `X-Hub-Signature-256` verified in constant time over the raw body, 5 MB cap, replay-protected by `X-GitHub-Delivery` (unique).

## OSV.dev

`POST /v1/querybatch` (500 queries per call) then `GET /v1/vulns/{id}` per unique id (cached per run). Queries by purl when available, otherwise ecosystem + name + version. Withdrawn advisories are ignored; alias groups are collapsed; severity comes from the advisory's `database_specific.severity` (GHSA) or `UNKNOWN`. Relaseal records OSV as the source of every finding and does not claim to be an authoritative vulnerability database.

## CI uploader and templates

`/ci/relaseal.sh` (served by every deployment) registers a release from any pipeline and sends its evidence through the public API: SBOM (generated with `syft` if none is given), artifact digests, a container image reference, a scanner report (generated with `trivy`/`grype` if available) and Sigstore bundles. It needs `RELASEAL_URL`, `RELASEAL_TOKEN` (API token with write scope) and `RELASEAL_PRODUCT`; all other variables are optional and documented at the top of the script. Uploads are idempotent (same release version, same SBOM digest), so re-running a pipeline does not duplicate evidence. By default an upload failure only warns; `RELASEAL_FAIL_ON_ERROR=1` fails the build.

Settings → API & webhooks shows ready-to-paste templates for GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines and Jenkins with the organization URL and product filled in.

| Endpoint (`/api/v1/releases/{release}/…`) | Body |
| --- | --- |
| `sbom` | CycloneDX or SPDX JSON |
| `scan-results` | Trivy (`--format json`), Grype (`-o json`), Snyk CLI (`--json`), Dependency-Track finding packaging format |
| `artifacts` | `{ artifacts: [{ name, sha256, sizeBytes?, kind? }] }` (`kind: "oci_image"` for images) |
| `images` | `{ reference }` — the digest is resolved from the registry |
| `attestations` | Sigstore bundle JSON (cosign `--bundle`, `gh attestation download`) |

## Scanner reports

Scanner reports go through the same pipeline as SBOM correlation. The release SBOM must be uploaded first: each reported vulnerability is matched to an SBOM component (by purl, else ecosystem + name + version) and reuses an existing vulnerability record when the scanner reports an alias (e.g. a CVE for an OSV/GHSA record). The scanner (`trivy`, `grype`, `snyk`, `dependency-track`) is recorded as the finding source. Findings for packages that are not in the SBOM are counted and returned as unmatched, not silently added. Unknown formats are refused, never guessed.

## Container images (OCI)

Image references are parsed with Docker Hub defaults (`nginx` → `docker.io/library/nginx:latest`), registries with ports and digests; repository names must be lowercase and registries valid hostnames. For public images Relaseal resolves the manifest digest anonymously (registry token flow) and lists OCI referrers to find attached Sigstore bundles. Private registries: send the digest and bundles from CI instead — Relaseal never stores registry credentials.

## Signatures and provenance (Sigstore, SLSA, GitHub attestations)

Bundles are verified with `sigstore` (Fulcio certificate chain, Rekor transparency-log inclusion, signature over the subject digest) against the public-good trust root, fetched over TUF from `tuf-repo-cdn.sigstore.dev`. The subject digest must match an artifact or image of the release; the signer identity (workflow, repository, issuer) and the SLSA provenance claims (builder, source repository, commit) are recorded and compared with the release. A bundle that fails verification is stored as evidence of the failure, never as a valid signature.

For GitHub repositories, artifact attestations are also fetched from the GitHub attestations API for each release asset digest (bundles are delivered Snappy-compressed; Relaseal decodes them without native modules).

## Issue trackers (Jira, Linear)

Connected per organization in Settings → Issue tracker; the credential is verified, then sealed with `APP_SECRET`.

- **Jira Cloud:** base URL `https://<site>.atlassian.net`, credential `email:API token` (Basic). **Jira Data Center:** personal access token (Bearer). Project `KEY` or `KEY/IssueType` (default Bug). REST API v2.
- **Linear:** API key and team key. GraphQL API.

Findings, risks and incident cases get a "Create issue" button; the issue links back to Relaseal. The scheduler syncs status (Jira status category, Linear state type → open / in progress / done) and can create issues automatically for new CRITICAL (or CRITICAL and HIGH) findings. Relaseal never closes or edits issues; the tracker status is shown as information, and decisions (VEX, risk acceptance) are still recorded in Relaseal.
