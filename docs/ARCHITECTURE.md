# Architecture

Relaseal is one Next.js (App Router) application on Vercel backed by PostgreSQL. No microservices, no queue broker, no graph database. The design goal is a **provider-independent Product Evidence Graph** that every compliance view is derived from.

```
 GitHub · GitLab · Bitbucket · Azure DevOps · Gitea        OSV.dev            Users
          │ RepositoryProvider/CIProvider      │ VulnerabilityProvider │ server actions
          ▼                                    ▼                       ▼
 ┌──────────────────────── src/server/services ─────────────────────────────┐
 │ sync (releases, CI, checks, artifacts, SBOM assets)   sbom (import)       │
 │ scan (correlation)  governance (VEX, risk, approval)  passport (read)     │
 │ exports (JSON, CycloneDX VEX, diff)  queries (graph questions, search)    │
 └──────────────┬─────────────────────────────────────────────┬─────────────┘
                │ withOrg(orgId): SET LOCAL ROLE relaseal_app  │ enqueue (same tx)
                ▼            + app.org_id → RLS                ▼
      PostgreSQL schema `relaseal`  ◄──────── jobs table ◄── after() / Vercel Cron
```

## Layers

| Layer | Path | Rule |
| --- | --- | --- |
| Domain (pure) | `src/server/domain` | No I/O. Canonical hashing, completeness, diff, VEX rules, roles, version ordering, purl identity. Unit-tested. |
| Providers | `src/server/providers` | Talk to external systems; return normalized types from `providers/types.ts`. Nothing provider-specific crosses this boundary. Contract-tested. |
| Services | `src/server/services` | Orchestrate providers + DB. Receive an explicit `Actor`; never read cookies/headers, so jobs, webhooks and tests reuse them. |
| Jobs | `src/server/jobs` | Postgres queue (`FOR UPDATE SKIP LOCKED`), retries with exponential backoff. |
| Auth | `src/server/auth` | Sessions, org resolution from URL slug + membership. |
| UI | `src/app/app/**` | Server components; mutations are server actions wrapped by `run()` (auth → tenant → permission → service → revalidate). |
| Marketing | `src/app/(page|cra|demo|pilot…)` | Unchanged public site and the isolated fictional demo. |

## Tenancy

- Organization is resolved from the URL slug **and** the session's membership (`requireOrg`). Client-supplied organization ids are never trusted; non-members get 404.
- Every tenant read/write runs in `withOrg(orgId, fn)`: a transaction that executes `SET LOCAL ROLE relaseal_app` and sets `app.org_id`. Every tenant table has an RLS policy `organization_id = current_org()` for USING and WITH CHECK. A query that forgets a filter still cannot see another tenant; with no org set it sees nothing.
- `systemDb()` (owner role) is used only for identity tables, cross-tenant routing (webhooks: which orgs track repo X) and job claiming. These call sites are few and listed in `SECURITY.md`.
- Tables live in schema `relaseal`, which Supabase does not expose through PostgREST; grants for `anon`/`authenticated` are revoked.

## Background work

Repository sync, evidence collection and vulnerability correlation never block a request. They are enqueued **in the same transaction** as the change that requires them (transactional outbox) and drained by:

1. `after()` immediately after the server action / webhook response, and
2. `/api/cron/jobs` (Vercel Cron, `CRON_SECRET`), which also schedules daily rescans so new advisories surface on old releases.

Why not a broker: volume is small (tens of jobs per release), Postgres gives atomic enqueue and idempotency (`dedupe_key` unique while queued/running), and it adds zero infrastructure. Revisit when sustained throughput exceeds what one cron-drained worker handles.

## Evidence integrity

- Each evidence record stores `content_hash = sha256(canonical JSON of normalized content)`. Identical re-capture is a no-op; changed content supersedes the old record (kept, linked via `superseded_by`).
- The **passport digest** is `sha256(canonical(basis))` where basis = release identity + sorted `(type, source, externalId, contentHash)` of active evidence, excluding approvals. Exports include the basis so anyone can recompute the digest (verified in tests and against the browser's WebCrypto).
- Approvals sign the digest. Any later evidence change produces a new digest and the approval shows as stale.
- `audit_events` is hash-chained per organization by a database trigger; `verify_audit_chain()` detects tampering. Updates/deletes are rejected for every role by trigger.
- No blockchain. Digital signatures (Sigstore/cosign or a KMS key) and RFC 3161 timestamping are the natural next step if a customer needs third-party verifiability.

## Data access patterns and indexes

| Question | Index |
| --- | --- |
| Releases of a product (ordered) | `releases(product_id, published_at desc)` |
| Evidence of a release | `evidence(release_id, captured_at)`, partial unique on active `(release, type, source, external_id)` |
| Components of an SBOM | `sbom_components(sbom_id)` |
| Releases containing a component | `sbom_components(component_version_id)` → `sboms` → `releases` |
| Releases affected by a vulnerability | `vulnerability_occurrences(vulnerability_id)`, `vulnerabilities using gin(aliases)` |
| Audit by org / entity | `audit_events(organization_id, id desc)`, `(organization_id, entity_type, entity_id)` |
| Webhook routing | `repositories(provider, external_id)` |

Component lists are paginated server-side; SBOMs are never shipped to the browser.

## Known scaling limits (measured, not yet a problem)

- Dashboard/product lists compute completeness by loading each passport (≈12 queries per release, 8–50 releases per page). Fine for pilots; replace with a materialised `release_summaries` table when a product exceeds a few hundred releases.
- Raw SBOMs are stored in `sbom_documents.raw` (TOAST-compressed, ≤ 50 MB). Move to object storage when total volume warrants.
- Vercel request bodies cap uploads at 4.5 MB; larger SBOMs arrive as release assets (≤ 50 MB) or, later, via signed uploads.

## Design system

Graphite/blue tokens from the marketing site, extended in `src/app/app/product.css` (`rs-` prefix). Dense tables that stack into cards below 860 px, keyboard-reachable tabs/expanders, visible focus, reduced-motion respected. Print stylesheet turns the report page into a PDF-ready document.
