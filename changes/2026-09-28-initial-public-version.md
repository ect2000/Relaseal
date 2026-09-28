# 2026-09-28 — Relaseal public validation release

## Baseline

Repository `ect2000/Relaseal` was empty, with an unborn main branch and no pending code. No prior files or history were replaced. Vercel CLI was authenticated.

## Implementation

1. Researched Commission, EUR-Lex and ENISA sources; recorded claim provenance and retrieval limitations.
2. Initialized current stable Next.js/React with TypeScript, Tailwind and ESLint. Kept dependencies small.
3. Defined graphite/blue visual identity with wordmark and layered SVG motif; built all product visuals in HTML/CSS.
4. Built complete landing narrative, release passport, release diff, SBOM, vulnerability, incident, evidence mapping, audience, pilot and FAQ sections.
5. Built nine-screen public demo, product selection, release history, interactive passport, browser history and JSON export.
6. Implemented pilot/scanner-interest flow, UTM attribution, server validation, same-origin protection, body cap, honeypot, Supabase adapter and shared rate-limit migration. Local test storage is separate.
7. Added analytics abstraction, metadata, OG image, sitemap, robots, legal notices and educational CRA page.
8. Added source, architecture, product, operations, validation and verification documents. No invented legal identity or production storage success.

## Decisions

- Native dialog and simple React state instead of a large UI framework.
- System fonts avoid external font availability and privacy dependencies.
- No Sites deployment: user explicitly requested Vercel and an existing repository.
- No public Supabase anon client is needed for this server-only ingestion path.
- No PostHog network traffic without consent; no consent UI in this first version.
- Demo percentages mean evidence coverage, never CRA compliance.
- Missing database credentials are an operational blocker for production leads, not a reason to fabricate persistence.

## Verification / deployment

Completed implementation and public deployment; production lead collection remains configuration-blocked as described below.

- Public URL: https://relaseal.vercel.app
- Local URL: http://localhost:3000
- Vercel project: `relaseal`.
- Final app deployment: `dpl_4bexuRfv8Mgn8qYkrfs6BywKSpSR`, https://relaseal-8aq369obv-3eemiliocastejon-gmailcoms-projects.vercel.app; state READY, production alias verified.
- App source commit: `6598e1f` (`feat: launch Relaseal landing and interactive release demo`), pushed to `origin/main`. The following documentation-only commit closes this record without changing deployed application code.
- Lint, typecheck, production builds and four unit tests passed. Five Playwright E2E tests passed.
- Final measured mobile Lighthouse: Performance 100, Accessibility 100, Best Practices 100, SEO 100. Axe found no violations in checked pages or the reporting dialog.
- Visual checks covered desktop/mobile landing and workspace; 1280×800 explicitly checked. Seven requested widths had no document overflow. A final dialog-centering correction was visually verified locally and in production.
- Real analytics pageview and custom-event requests returned 200 after enabling Vercel Web Analytics. Production canonical origin and security headers were verified.
- Production lead API returns 503 and the submit button is disabled: Supabase URL/service role and actual operator name/contact have not been supplied. No live lead was stored or falsely acknowledged.
- `.env.local`, local test leads and screenshots/reports are ignored; `.vercelignore` excludes them from deployment uploads.
- Git push succeeded. Vercel GitHub auto-deploy connection failed both before and after the initial push. The Vercel GitHub integration needs access to `ect2000/Relaseal`; CLI deployments work independently. Do not confuse this with a Git push failure.

## Final corrections after QA

- Gave workspace navigation a stable accessible name independent of badge counts.
- Wrapped change-description text for reliable semantics/testing.
- Increased sidebar caption contrast and corrected passport heading order.
- Added an accessible dialog title and explicit centering after Tailwind's reset removed browser margins.
- Removed a social-image glyph that caused an optional font-download warning.
- Preserved attribution through internal full navigations; only external referrer origins are retained.
- Made optional analytics tolerate unavailable browser storage.
- Exported selected historical release metadata consistently in demo JSON.
- Formatted source and recorded complete implementation coverage in `/docs/REQUIREMENTS.md`.

Full evidence, limitations and operations: [verification](../docs/VERIFICATION.md), [deployment](../docs/DEPLOYMENT.md), [documentation index](../docs/README.md).
