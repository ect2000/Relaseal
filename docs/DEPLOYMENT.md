# Deployment and operations

## Local

Node 24, npm. PostgreSQL 15+ binaries on PATH (`initdb`, `pg_ctl`, `psql`).

```sh
npm ci
npm run db:local -- init      # creates .data/pg on port 54329 + relaseal, relaseal_test, relaseal_e2e; migrates
cp .env.example .env.local     # set DATABASE_URL=postgres://relaseal@localhost:54329/relaseal, ALLOW_SIGNUP=true
npm run dev
```

Open http://localhost:3000/signup. Connect any public GitHub repository with releases (e.g. `aquasecurity/trivy`).

Tests:

```sh
npm run lint && npm run typecheck && npm test
TEST_DATABASE_URL=postgres://relaseal@localhost:54329/relaseal_test npm run test:integration
npm run build && E2E_DATABASE_URL=postgres://relaseal@localhost:54329/relaseal_e2e npm run test:e2e
```

## Production (Vercel + Supabase Postgres)

1. **Database.** Create a Supabase project (EU region for EU customers). Run migrations with the *direct* connection string as the `postgres` role:
   `DATABASE_URL=<direct url> npm run db:migrate`. The migration creates schema `relaseal`, role `relaseal_app`, RLS policies, triggers, and revokes `anon`/`authenticated`.
2. **Runtime connection.** Set `DATABASE_URL` in Vercel to the *pooled* transaction-mode URL (port 6543). `prepare: false` is already configured.
3. **Secrets.** `APP_SECRET` (32+ random chars; also encrypts provider tokens, TOTP and webhook secrets — rotating it requires re-entering provider tokens and re-enrolling 2FA), `CRON_SECRET` (Vercel sends it as `Authorization: Bearer`), `ALLOW_SIGNUP=false` for invitation-only pilots.
4. **GitHub App** (optional but needed for private repos): create an App with the permissions and URLs in `PROVIDERS.md`, then set `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_APP_CLIENT_ID`, `GITHUB_APP_CLIENT_SECRET`, `GITHUB_WEBHOOK_SECRET`.
5. **Cron.** `vercel.json` schedules `/api/cron/jobs` daily (Hobby limit). On Pro, change to `*/5 * * * *` for faster retries and the 6-hourly repository sync fallback; normal processing already happens immediately via `after()` and webhooks.
   Optional one-click OAuth: register an OAuth app per provider and set `GITLAB_OAUTH_*`, `BITBUCKET_OAUTH_*`, `AZURE_OAUTH_*`, `GITEA_OAUTH_*` (`PROVIDERS.md` → One-click OAuth).
   GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo and GitHub Enterprise otherwise need no server configuration: admins connect them in Settings → Integrations (see `PROVIDERS.md`). The deployment must be reachable from the code host for webhooks (`/api/webhooks/{provider}/{connection}`).
   Self-hosted with a Git server on a private network (e.g. Bitbucket Data Center at `10.x`): set `ALLOW_PRIVATE_PROVIDER_HOSTS=true`. Leave it `false` on any multi-tenant deployment — it disables the SSRF protection for provider URLs.
6. Deploy, sign up the operator account, create the organization, then set `ALLOW_SIGNUP=false` if desired.

Without `DATABASE_URL` the public site runs exactly as before and `/app` returns 404 / `/login` explains the workspace is not configured.

### Billing (Stripe, optional)

Without `STRIPE_SECRET_KEY` there are no plan limits (self-hosted, or a managed deployment billed by contract). To charge through Stripe:

1. Create two recurring EUR prices (Team, Business; tax-exclusive) and set `STRIPE_PRICE_TEAM`, `STRIPE_PRICE_BUSINESS`.
2. Add a webhook endpoint `https://<host>/api/billing/webhook` with the events `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`; set its signing secret as `STRIPE_WEBHOOK_SECRET`.
3. Enable the Customer Portal (invoices, payment method, cancellation) and Stripe Tax / tax ID collection if you invoice EU businesses.

New organizations start a 30-day trial (10 products, 10 members, SSO and SCIM). Afterwards: Free (1 product, 3 members), Team (10 / 15), Business (50 / 100, SSO, SCIM), Enterprise (unlimited, by contract). A failed payment keeps the plan for 14 days. Limits block only *adding* products, members, SSO and SCIM tokens — existing evidence always stays readable and exportable.

### Self-hosting with Docker

```sh
cp .env.example .env    # APP_SECRET (32+ chars), NEXT_PUBLIC_SITE_URL, POSTGRES_PASSWORD, ALLOW_SIGNUP
docker compose up -d --build
```

Three services: `db` (PostgreSQL 17, volume `db-data`), `worker` (applies migrations, then drains jobs every `WORKER_POLL_MS` and runs the schedulers every `WORKER_SCHEDULE_MS`) and `app` (Next.js standalone on `RELASEAL_PORT`, default 3000; starts after the worker is healthy). Put a TLS reverse proxy (Caddy, nginx, Traefik) in front of the app. With a worker running, no external cron is needed; `CRON_SECRET` can stay empty.

Upgrades: `git pull && docker compose up -d --build` — the worker applies new migrations before the app starts. Back up the `db-data` volume (`pg_dump`) and keep `APP_SECRET` with the backup: stored provider tokens, SSO client secrets and TOTP seeds cannot be decrypted without it.

### Outbound network access

The server calls, depending on the features used: the code hosts you connect; `api.osv.dev` (vulnerabilities); `tuf-repo-cdn.sigstore.dev` and `rekor.sigstore.dev` (Sigstore signature verification); container registries for image digests and OCI referrers; the identity providers configured for SSO (discovery, JWKS, token endpoints); `*.atlassian.net` / your Jira and `api.linear.app` for issue trackers; `api.stripe.com`; Resend; your Sentry host; the AI provider when enabled. Provider and tracker URLs are fetched through the SSRF guard (public addresses only, unless `ALLOW_PRIVATE_PROVIDER_HOSTS=true`).

## Lead capture (unchanged)

Apply `supabase/migrations/202609280001_leads.sql`, set `NEXT_PUBLIC_SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `LEGAL_OPERATOR_NAME`, `LEGAL_CONTACT_EMAIL`. Without them the pilot form is disabled and the API returns 503.

## Environment reference

See `.env.example` — every variable is documented there. Missing optional integrations disable themselves cleanly:

| Missing | Effect |
| --- | --- |
| `DATABASE_URL` | Product workspace disabled; marketing site and demo work |
| GitHub App variables | Only public repositories; Settings shows "not configured" |
| `GITHUB_PUBLIC_TOKEN` | Public mode limited to 60 GitHub API requests/hour per server IP |
| `ALLOW_PRIVATE_PROVIDER_HOSTS` | (default) Code hosts on private/internal addresses are refused |
| `*_OAUTH_CLIENT_ID/SECRET` | No "Connect with …" buttons; admins connect with access tokens (same features) |
| public https `NEXT_PUBLIC_SITE_URL` | Webhooks cannot be created or delivered; releases are picked up by the 6-hourly sync |
| `CRON_SECRET` | `/api/cron/jobs` returns 401; jobs still run via `after()` |
| `AI_PROVIDER` | Assistant answers deterministically; AI drafts hidden |
| `RESEND_API_KEY` / `EMAIL_FROM` | No email notifications (webhooks still work) |
| `STRIPE_SECRET_KEY` | No plans or limits; Settings → Billing says so |
| `SENTRY_DSN` | Errors are only logged |
| worker process | Jobs run via `after()` and the cron route only |

## Operations

- Logs are single-line JSON (`event` field): `job.succeeded`, `job.failed`, `webhook.processed` (with `provider`), `webhook.bad_signature`, `repository_syncs.scheduled`, `auth.login_failed`, `action.failed`. Sensitive keys are redacted.
- Health: `GET /api/health` returns `ok`, `degraded` (jobs waiting more than 15 minutes — is the worker or cron running?) or 503 when the database is unreachable. Counts only, no tenant data; use it for load balancers and uptime monitors.
- Errors: with `SENTRY_DSN`, every `log.error` (failed jobs, failed actions, webhook errors) is reported with redacted context.
- Failed jobs (last 7 days) are listed on the organization overview. Jobs retry with exponential backoff (30 s → 1 h, 5 attempts).
- Audit chain: `select relaseal.verify_audit_chain('<org uuid>')` returns `null` when intact.
- Backups: rely on Supabase PITR; evidence is designed to be retained for years (`EVIDENCE-MODEL.md`).
