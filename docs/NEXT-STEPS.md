# Next steps (handoff 2026-10-01)

Branch `cra-ci` (not pushed, not merged). Commits on top of `main` (894b0ef):

| Commit | What |
| --- | --- |
| `055a508` | CRA outputs: ENISA SRP assistant, CVD policy + public intake + security.txt, CSAF 2.0 advisories, EU declaration of conformity (ES/EN) |
| `95d1d97`, `143a49f` | CI: uploader script `/ci/relaseal.sh` + templates (GitHub, GitLab, Bitbucket, Azure, Jenkins), scanner imports (Trivy, Grype, Snyk, Dependency-Track), artifacts/images API, Sigstore/SLSA verification, GitHub artifact attestations |
| `543215f` | SSO (OIDC + SAML), DNS-verified domains, SCIM 2.0 |
| (this commit) | Billing (Stripe Checkout/Portal/webhook, plans, limits, trial) |

Migrations added: `0009`–`0012` (apply with `npm run db:migrate`).
State at handoff: lint, typecheck, build clean; 72 unit, 39 integration and 6 E2E tests passing.

## Pending (from the agreed improvement list, excluding live validation)

### B2B (in progress)
- [ ] **Trust center / share links** — tables exist (`share_links`, migration 0011). To build: service (create/revoke link, token hashed, expiry, label = customer), public page `/share/{token}` (passport summary, completeness, digest, SBOM original, CycloneDX VEX, CSAF advisories, approved declaration), view counter, UI on the release page.
- [ ] **Jira / Linear** — tables exist (`tracker_connections`, `issue_links`). To build: connection settings (Jira Cloud base URL + email:API token; Linear API key; sealed), "Create issue" on findings/risks/incidents, status sync in cron (Jira status category, Linear state type), optional auto-create for CRITICAL/HIGH.
- [ ] Billing: E2E/integration of checkout with a Stripe test key; docs for price IDs and webhook events (`checkout.session.completed`, `customer.subscription.*`).

### Operations
- [ ] Dockerfile (Next standalone) + `docker-compose.yml` (PostgreSQL + app + worker) for self-hosting.
- [ ] Worker process (`scripts/worker.ts`): drains jobs and runs the schedulers every minute (no dependency on Vercel Cron).
- [ ] Error monitoring (Sentry DSN, server errors from `log.error`) and `/api/health` (DB, queue depth, oldest job).
- [ ] Pagination on long lists (products, vulnerabilities, audit, repositories > 1000).

### Spanish UI
- [ ] i18n (es/en) with per-user language; start with navigation, settings, incidents/SRP, disclosure, declaration, repositories.

### Docs to update for everything above
- [ ] `PROVIDERS.md` (scanners, OCI, attestations), `SECURITY.md` (SSO, SCIM, SRP, public intake, billing webhook), `DEPLOYMENT.md` + `.env.example` (Stripe vars, sigstore network access to tuf-repo-cdn.sigstore.dev / rekor), `PRODUCT.md`, `ROADMAP.md`, site claims (landing/FAQ: SSO, CI templates, CRA outputs).

## Not verified live (needs real accounts)
- OAuth apps (GitLab/Bitbucket/Azure/Gitea), managed webhooks creation, Bitbucket DC / Azure DevOps / GHES instances.
- SSO against a real IdP (Entra/Okta/Google) — tested with simulated IdPs signing real JWTs / SAML assertions.
- Stripe checkout with a test account.
- ENISA SRP has no API: the assistant prepares fields; submission is manual.
