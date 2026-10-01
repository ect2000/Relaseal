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

Repository picker: product page → *Browse repositories* lists what the connection's token can see (`listRepositories`). Connecting a repository through any integration (GitHub App or token) requires `org.manage`, because those repositories can be private.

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
