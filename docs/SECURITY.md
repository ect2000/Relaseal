# Security

Relaseal stores evidence that customers may rely on in front of auditors and market surveillance authorities. Integrity of history and tenant isolation are the top priorities.

## Threat model (summary)

| Asset | Threat | Primary control |
| --- | --- | --- |
| Tenant data | Cross-tenant read/write (IDOR, forgotten filter) | Org from slug + membership; RLS on every tenant table via `SET LOCAL ROLE relaseal_app` + `app.org_id`; fail-closed without context |
| Decisions, approvals, audit | Silent rewrite | Append-only triggers for every role, no DELETE grants, column-level UPDATE grants, hash-chained audit log with per-org sequence |
| Evidence meaning | Weakening policy or evidence after approval | Digest covers evidence content and the evidence policy; approvals bind to a digest; stale approvals are shown |
| Provider credentials | Leakage | GitHub App installation tokens minted per request, memory-only. Token connections (GitLab, Bitbucket, Azure DevOps, Gitea, GHES): verified before saving, sealed with AES-256-GCM, never selected for display, wiped on disconnect; admin-only (`org.manage`). Never logged (redacting logger), never sent to the browser |
| Ingestion | SSRF, parser abuse, DoS | Fixed API hosts for SaaS; customer-supplied hosts validated (https, no private/internal targets) and every connection's resolved addresses checked at connect time (DNS-rebinding safe; opt-out only for self-hosted via `ALLOW_PRIVATE_PROVIDER_HOSTS`); API calls pinned to the connection origin without redirects; credentials never forwarded to other origins; validated coordinates, single allow-listed redirect for assets without credentials, size caps while streaming, SBOM depth/count/size limits, per-org pending-job cap, fair claiming |
| Accounts | Credential stuffing, enumeration | scrypt, rate limits per IP and per (email, IP), uniform login errors, invitation-based membership |
| OAuth connections | Login CSRF, code injection, token theft, refresh races | PKCE (S256); sealed state (org, user, provider, verifier, 10-minute expiry) bound to an HttpOnly nonce cookie; admin role re-checked on callback; identity verified before saving; tokens sealed at rest and refreshed under a row lock; revocation surfaced, never silently retried |
| Webhook management | Excess privilege | Optional: write access to hooks is requested only when the admin opts in (GitLab `api` scope); Relaseal only creates, updates and deletes its own hook (matched by its URL) |
| Webhooks | Spoofing, replay, cross-tenant effects | HMAC-SHA256 over raw body or per-connection secret token (constant time), delivery-id idempotency, state-changing GitHub App events re-verified with GitHub; token-connection webhooks are scoped to one connection's repositories and secrets are rotatable |

## Controls in place

- **AuthN:** email + password (scrypt N=2^15, r=8, p=1) with optional TOTP second factor (RFC 6238, replay-protected, encrypted secret, single-use hashed recovery codes) and an organization policy to require it; 30-day DB sessions (other sessions revoked on password change or MFA enrolment); the cookie holds a random 256-bit token and only its SHA-256 is stored. `__Host-` cookie in production, `HttpOnly`, `Secure`, `SameSite=Lax`.
- **AuthZ:** roles OWNER, ADMIN, SECURITY, ENGINEER, VIEWER (`src/server/domain/roles.ts`). Asserting "not affected", accepting risk, recording risk reviews, approving releases and changing the evidence policy require Security/Admin/Owner. Connecting repositories through the GitHub App requires Admin/Owner.
- **CSRF:** server actions are protected by Next.js Origin/Host checks. The only side-effecting GET (export) rejects `Sec-Fetch-Site: cross-site|same-site` and is deduplicated.
- **Redirects:** post-login `next` accepts only `/app…` paths; other redirects are fixed or built from server data.
- **Input validation:** zod / explicit validators on every action; uuids validated; LIKE wildcards escaped; URLs restricted to http(s) before rendering as links.
- **Headers:** CSP (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`), HSTS, nosniff, DENY framing, restrictive Permissions-Policy. `unsafe-eval` only in development.
- **Secrets:** server-only env, validated at first use; integrations disable themselves when unset; `APP_SECRET` mandatory outside development/test.
- **Logging:** single-line JSON with recursive redaction of token/secret/password/authorization/cookie/private/api-key fields. Raw exception text is never shown to tenants (only messages Relaseal authored).
- **Dependencies:** `npm audit` clean on 2026-10-01 (drizzle-kit was dropped because of a transitive esbuild advisory; migrations are hand-written SQL).

## Enterprise identity, public surfaces and billing

| Surface | Threat | Control |
| --- | --- | --- |
| SSO (OIDC) | Login CSRF, code injection, token substitution | Authorization code + PKCE (S256); sealed state (org, nonce, verifier, `next`, 10-minute expiry) bound to a cookie nonce; `id_token` verified against the issuer's JWKS (issuer, audience = client id, 2-minute skew) and its `nonce` checked; `email_verified: false` refused. Client secret sealed with `APP_SECRET` |
| SSO (SAML) | Forged or replayed assertions | Signed assertions required (SHA-256), audience = SP entity id, 2-minute skew; assertion ids remembered for 24 h and replays refused (`sso_assertions`); RelayState sealed and bound to a cookie |
| SSO (both) | An IdP signing in addresses it does not own | SSO only accepts emails of domains the organization proved via DNS TXT; existing accounts are linked only on a verified-domain match. SSO sessions count as MFA (`sessions.auth_method`). When SSO is required, password sign-in is refused for members; owners keep password access for emergencies (protect them with 2FA) |
| SCIM 2.0 | Token theft, privilege escalation | Bearer tokens shown once, stored as SHA-256, revocable, last use recorded; SCIM can create, update and deactivate members but cannot change or deactivate owners; plan limits apply |
| Vulnerability intake (`/trust/{org}/security`) | Spam, abuse | No account needed; 5 reports per IP per hour and 100 per organization per day; length limits; reports are data only (never rendered as HTML); the policy page and `security.txt` are published only when the organization enables them |
| Customer share links (`/share/{token}`) | Link leakage, enumeration, over-sharing | 32-character random tokens stored as SHA-256 and shown once; optional expiry; revocable; views counted; `noindex`; downloads rate limited (120/h per IP) and `no-store`. Only TLP:WHITE/GREEN advisories and the EU declaration *approved at its current digest* are included; creating links requires an approval role |
| Issue trackers | Credential leakage, SSRF | Jira/Linear credentials verified, sealed, never displayed; Jira base URL through the SSRF guard; Relaseal only creates issues and reads their status |
| Stripe webhook | Spoofed plan changes | `Stripe-Signature` v1 HMAC-SHA256 over `t.payload` in constant time, 5-minute tolerance; event ids stored (`billing_events`) so retries are idempotent; the organization comes from Relaseal's own metadata on the Stripe customer/subscription |
| Health endpoint | Information disclosure | Counts only (queue depth, oldest job age), no tenant data |
| Error reporting (Sentry) | Leaking secrets to a third party | Same redaction as the logger; only server errors; rate limited to 30/min |

ENISA's Single Reporting Platform has no API: Relaseal prepares the fields and records what the user submitted (reference, time, content digest); it never submits on the user's behalf.

## Privileged (system) database access

Owner-role queries bypass RLS and are confined to: identity (`users`, `sessions`, `memberships`, `invitations`, `organizations`), auth rate limits, webhook routing (find orgs tracking a repository id), job claiming, cron housekeeping, and migrations. None takes tenant ids from user input without a membership check.

## Review log

### 2026-10-01 — Phase 1 review (independent reviewer agent)

No cross-tenant read/write path was found. Confirmed issues and fixes (migration `0002_hardening.sql` + code):

| # | Finding | Fix |
| --- | --- | --- |
| 1 | Global job dedupe key; unvalidated ids enqueued; unfair FIFO | Dedupe unique per org; entity existence checked under RLS before enqueue; 300 pending jobs/org cap; round-robin claiming |
| 2 | Audit chain could fork under concurrent writers (reproduced: 60 parallel writers broke verification at event 17) | Per-org `audit_heads` row locked `FOR UPDATE`, chain on `seq`; existing pre-production rows re-anchored; concurrency test added |
| 3 | Engineers could weaken the evidence policy before approval | Policy changes need `release.approve`; policy is part of the digest basis |
| 4 | GitHub installation binding accepted any user who can see the installation | Require personal-account ownership or active org admin; App-backed repo connection limited to admins |
| 5 | Direct member insertion enabled email enumeration and unsolicited org membership | Invitations accepted by the invitee; generic responses; per-org/day invite limit; org creation limited to 5/day/user; sign-up default off |
| 6 | Export GET wrote immutable rows (CSRF / growth) | `Sec-Fetch-Site` guard; hourly dedupe per user/digest/format |
| 7 | Failed webhook deliveries could not be redelivered; replayed installation events | Delivery row removed on failure; installation state re-read from GitHub |
| 8 | Per-email lockout of victims; unbounded rate-limit rows | Key per (email, IP) + per IP; cron janitor for rate limits, expired sessions, old jobs |
| 9 | Raw error text persisted and shown | Only Relaseal-authored messages persisted; others "Internal error (logged)" |
| 10 | Ingest DoS via attacker-controlled public repos | Asset hashing budget 100 MB/release, SBOM 50 MB/100k components, per-org job cap |

Hardening also applied: superseded evidence cannot be reactivated (trigger); `releases` UPDATE limited to collection columns; no UPDATE on `sboms`; owner-demotion race closed by locking all membership rows; audit cursor validated; vulnerability search escaped and length-capped.

### 2026-10-01 — Phase 2/3 review (independent reviewer agent)

No tenant-isolation break, XSS or SQL injection found. Confirmed issues and fixes (`0005_hardening.sql` + code):

| # | Finding | Fix |
| --- | --- | --- |
| 1 | Write API buffered chunked bodies before checking size | Streaming reader with hard byte cap; missing/invalid `Content-Length` handled |
| 2 | API tokens outlived their creator's authority | Token valid only while its creator is still Owner/Admin of the org; FK to users; default expiry 90 days |
| 3 | No separation of duties on approvals | Authors cannot approve their own risk revision / technical file version / incident report / scope assessment when another approver exists; single-approver orgs are allowed and recorded as `selfApproval` |
| 4 | Foreign parent ids accepted where FK checks bypass RLS (existence oracle) | Parents verified via RLS-filtered reads (`assertProduct`, incident checks) |
| 5 | Slow webhook receivers could pin a worker | Socket destroyed after status; 15 s hard deadline |
| 6 | IPv6 SSRF ranges missing (6to4, Teredo, NAT64 local, IPv4-compatible, site-local, documentation) | Added to the blocklist |
| 7 | Reference/key numbering races | Per-org / per-product advisory locks |

Hardening also applied: AI drafting limited to roles with write access, records fenced and declared as data in the system prompt; evidence link/unlink recorded in requirement history; column-level UPDATE grants for risks, incidents, technical documents, requirement mappings, variants; permanent 4xx webhook failures stop retrying; `nosniff` on incident exports; strict identifier format on the vulnerability API.

### Accepted / open

- CSP still allows `'unsafe-inline'` scripts (Next.js inline runtime). Move to nonce-based CSP.
- `relaseal_app` can write the shared OSV `vulnerabilities` catalogue (needed during scans). Only scan code writes it, from provider data; move to a system path if tenant-controlled code paths ever touch it.
- No separation-of-duties rule (one Security user may review risk and approve). Product setting planned.
- Exports include the exporter's name and email and internal user ids; disclosed in the UI notice.
- No SSO yet (GitHub sign-in planned).
- No external penetration test has been performed.

## Reporting vulnerabilities in Relaseal

Until a published security.txt exists, report privately to the operator contact configured in `LEGAL_CONTACT_EMAIL`.
