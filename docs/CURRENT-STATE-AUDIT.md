# Current-state audit — 2026-10-01

Audited before any Phase 1 implementation work. Baseline commit: `5075843`.

## 1. What exists

| Area | Implementation |
| --- | --- |
| Stack | Next.js 16.3 App Router, React 19.3, TypeScript 6, Tailwind 4 + ~2,900 lines of hand-written CSS, Zod 4, Lucide, Vercel Analytics |
| Routes | `/` landing, `/demo` (9-screen client-side workspace), `/pilot` lead form, `/api/leads`, `/cra`, `/privacy`, `/imprint`, `/thank-you`, robots/sitemap/OG |
| Data | One table (`leads`) + rate-limit table/RPC in `supabase/migrations/202609280001_leads.sql`. Accessed through Supabase REST with the service-role key from server-only modules. Local dev writes JSONL to `.data/` |
| Demo | `src/lib/demo-data.ts` — fictional Northstar Devices GmbH, three products, three Agent releases, hard-coded metrics (184 components, 27 evidence, 92 %) |
| Tests | 4 unit tests (lead validation), 5 Playwright E2E (landing/demo/pilot flows, axe checks) |
| Deploy | Vercel project `relaseal`, public at relaseal.vercel.app. Lead storage disabled (no Supabase credentials, no operator identity) |

Baseline checks executed on 2026-10-01: `npm ci` (0 vulnerabilities), `npm run lint` ✓, `npm run typecheck` ✓, `npm test` 4/4 ✓, `npm run build` ✓. Visual review of landing and demo at 1440 px in the in-app browser: renders correctly.

## 2. What really works

- Landing page, CRA explainer and legal pages (static).
- Pilot lead capture: validation, same-origin check, 16 KiB body cap, honeypot, atomic rate limit (when Supabase configured), honest 503 when storage missing. Well built.
- Security headers + CSP in `next.config.ts`.
- Analytics instrumentation, consent-gated optional PostHog.

## 3. What is pure demo

Everything product-related. `/demo` is a client component reading a static fixture: no persistence, no accounts, no GitHub, no SBOM parsing, no vulnerability data, no VEX, no audit log. "Export JSON" serialises the fixture. The reporting-package dialog is static. Labelling is honest ("Demo workspace", "fictional").

## 4. What is missing (relative to Phase 1)

Accounts/auth, organizations/tenancy, a domain model, any provider integration, SBOM parsing, vulnerability correlation, decisions/VEX, evidence ledger, audit log, completeness engine, diff engine, real export, background jobs, structured logging. In short, the product does not exist yet; the marketing site and an interactive mock do.

## 5. Keep / refactor / delete

| Item | Decision | Reason |
| --- | --- | --- |
| Landing, `/cra`, legal pages, pilot form, lead API | **Keep** | Good quality, honest copy, tested. Update CTA/FAQ only as real capabilities land |
| Visual language (graphite/blue, mono eyebrows, fine borders) | **Keep and extend** | Fits "premium developer infrastructure". Product app reuses tokens |
| `/demo` + `demo-data.ts` | **Keep, isolated** | Sales asset. It never touches the database, so no demo/real mixing risk. Do not build the real app on top of its client-side state model |
| `passport.tsx` / `demo-app.tsx` components | **Do not reuse as product code** | Tightly coupled to fixture shapes (`ReleasePassport` with string metrics like `"92%"`). Real app gets server-rendered components backed by the domain model |
| Supabase REST via service-role key | **Do not extend for product data** | Service-role REST bypasses RLS entirely; fine for one insert-only lead table, dangerous as the pattern for multi-tenant evidence data |
| `ReleasePassport` interface in demo-data | **Replace** (for the product) | Flat, denormalised, no relationships; would become the "one huge JSON" anti-pattern |
| `docs/ARCHITECTURE.md` "no provider framework" stance | **Superseded** | Correct for a landing; now a GitHub integration is actually being built, so the provider seam is justified |

Nothing needs deleting.

## 6. Dangerous to build on

1. **Service-role-everything data access.** Must not become the pattern for tenant data. Product data needs per-request tenant scoping with RLS as a second line of defence.
2. **Client-side state as source of truth** (demo). The real passport must be server-derived; the browser never decides organization, completeness or digests.
3. **Unsourced percentages.** The demo's "92 %" has no definition. The real metric must be deterministic and explained.
4. **`public` schema on Supabase** is exposed through PostgREST by default. Product tables must live in a non-exposed schema with grants revoked from `anon`/`authenticated`.

## 7. Security observations (baseline)

- CSP allows `'unsafe-inline'` scripts (Next.js inline runtime). Acceptable for now; nonce-based CSP is a later hardening item.
- No auth exists, so no auth bugs, but also nothing to protect yet.
- Lead rate-limit keys rotate daily (documented). Fine.
- No dependency scanning in CI (no CI at all). `npm audit` clean on 2026-10-01.

## 8. Regulatory copy

Copy is careful: no compliance scores, no certification claims, sources linked. The CRA claim register was re-verified on 2026-10-01 against the official text (see `CRA-SOURCES.md`). One citation error was found and fixed: the old register cited Art 14(5) for an "ongoing incident" exception; 14(5) defines "severe incident" criteria and intermediate reports are 14(6). The FAQ statement "integrations are planned" becomes inaccurate once GitHub import ships, so it is updated with that change.

## 9. Design gaps

- No product UI exists beyond the demo. The demo's Release Passport is a good visual reference but light on traceability (no source links, no hashes per evidence, no decision history).
- Demo tables rely on horizontal scroll on mobile. Real app uses stacked rows below 720 px.

## 10. Data-model concerns

There is no product model. The demo shape conflates product, release and metrics. See `EVIDENCE-MODEL.md` for the relational model replacing it.

## 11. Recommended changes (executed in this pass)

1. PostgreSQL domain model in a dedicated `relaseal` schema, Drizzle ORM, hand-reviewed SQL migrations; RLS on every tenant table enforced through `SET LOCAL ROLE relaseal_app` + `app.org_id`.
2. First-party email/password auth with DB sessions (no third-party auth dependency needed to run a pilot); org membership roles OWNER/ADMIN/ENGINEER/SECURITY/VIEWER.
3. Provider seam (`RepositoryProvider`, `SbomParser`, `VulnerabilityProvider`) with GitHub (public-repo mode now, GitHub App mode when credentials exist), CycloneDX/SPDX, OSV.
4. Postgres-backed job queue drained by `after()` and a cron route — no new infrastructure.
5. Release Passport: evidence ledger, completeness, deterministic digest, diff, decisions/VEX, approvals bound to digest, append-only hash-chained audit log, JSON/CycloneDX-VEX/printable export.
6. Keep `/demo` as clearly-labelled demo; add sign-in path from landing.
