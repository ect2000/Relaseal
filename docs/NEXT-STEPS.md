# Next steps (handoff 2026-10-02)

Branch `cra-ci` (not pushed, not merged). Commits on top of `main` (894b0ef):

| Commit | What |
| --- | --- |
| `055a508` | CRA outputs: ENISA SRP assistant, CVD policy + public intake + security.txt, CSAF 2.0 advisories, EU declaration of conformity (ES/EN) |
| `95d1d97`, `143a49f` | CI: uploader script `/ci/relaseal.sh` + templates, scanner imports (Trivy, Grype, Snyk, Dependency-Track), artifacts/images API, Sigstore/SLSA verification, GitHub artifact attestations |
| `543215f` | SSO (OIDC + SAML), DNS-verified domains, SCIM 2.0 |
| `6549fe2` | Billing (Stripe Checkout/Portal/webhook, plans, limits, 30-day trial) |
| `469e323` | Customer share links for release evidence |
| `66989c1` | Jira and Linear issues for findings, risks and incidents |
| `86553d6` | Docker images + compose, worker, Sentry, `/api/health`, pagination |
| `ace4c9a` | Spanish interface with per-user language |
| (this commit) | Docs (PROVIDERS, SECURITY, DEPLOYMENT, PRODUCT, ROADMAP, `.env.example`) and site claims |

Migrations added: `0009`–`0013` (apply with `npm run db:migrate`; the Docker worker applies them itself).

All items of the agreed improvement list are built, except live validation (done by the user).

## For the user's tests (needs real accounts)
- OAuth apps (GitLab/Bitbucket/Azure/Gitea), managed webhook creation, Bitbucket DC / Azure DevOps / GHES instances.
- SSO against a real IdP (Entra/Okta/Google) and SCIM from that IdP — tested with simulated IdPs signing real JWTs / SAML assertions.
- Stripe checkout with a test account (price IDs and webhook events in `DEPLOYMENT.md` → Billing).
- Jira Cloud / Data Center and Linear workspaces.
- ENISA SRP has no API: the assistant prepares fields; submission is manual.
- `docker compose up` on the target server, behind a TLS proxy.

## Known gaps / follow-ups
- Spanish covers navigation, overview, products list, repositories, vulnerabilities, incidents, disclosure, advisories, declaration, release sharing and supply chain, settings, SSO, billing and account. Still English: release detail tabs, product management pages (profile, requirements, risks, technical file), audit log, assistant, API & webhooks page, sign-in/sign-up, public share page, status labels from shared components (e.g. "Not approved"), provider help texts, server action messages.
- Billing has no end-to-end test against Stripe's test mode.
- Pagination: the repositories page still loads every discovered repository at once (fine below ~1000).
