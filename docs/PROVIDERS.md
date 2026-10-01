# Providers

Contracts: `src/server/providers/types.ts`. Contract tests: `tests/unit/providers.test.ts` (`contract()` must pass for every `SourceProvider`).

| Interface | Implemented | Planned |
| --- | --- | --- |
| `RepositoryProvider` (repo, releases, tag → commit, compare) | GitHub | GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo |
| `CIProvider` (runs + checks for a commit) | GitHub Actions + check runs | GitLab CI, Jenkins, Azure Pipelines, CircleCI |
| `ArtifactProvider` (bounded download) | GitHub release assets | GitLab artifacts, Artifactory, Nexus, S3, OCI registries |
| `VulnerabilityProvider` | OSV.dev | GitHub advisories via App, Snyk, Trivy/Grype result import, Dependency-Track |
| SBOM parsing | CycloneDX JSON 1.2–1.6, SPDX JSON 2.2–2.3 | CycloneDX XML, SPDX tag-value, SPDX 3.0 |
| Issue trackers | — (ticket URL on decisions) | Jira, Linear, GitHub/GitLab Issues |
| AI | interface only (`AI_PROVIDER=none`) | Anthropic, OpenAI behind one interface |

Adding a provider = implement the interface, map to normalized types, add a `contract()` call with recorded fixtures, extend `provider_connections.provider` check constraint. The domain and UI do not change.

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
