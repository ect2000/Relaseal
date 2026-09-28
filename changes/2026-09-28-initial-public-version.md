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

Work in progress; actual commands, visual QA, production URL and remaining dependencies will be recorded in `docs/VERIFICATION.md` before handoff.
