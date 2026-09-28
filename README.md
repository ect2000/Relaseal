# Relaseal

**Evidence for every release.** A public product validation site for release evidence infrastructure: landing, interactive Release Passport demo and founding pilot capture.

## Start

```sh
npm ci
npm run dev
```

Open http://localhost:3000. Node 24 LTS recommended. Configuration is documented in `.env.example`; never commit secrets.

## Stack and architecture

Next.js App Router, React, TypeScript, Tailwind CSS 4, a small custom design system, Lucide icons, Zod and Vercel Analytics. One application, no microservices. Fictional data is centralized in `src/lib/demo-data.ts`. Leads use a server-only repository with Supabase and local development adapters.

## Lead capture

Development writes test leads to ignored `.data/leads.jsonl`. Production requires the included Supabase migration, project URL and server service-role credential. Without them the app explicitly disables collection, rather than pretending to save. Public database roles cannot read or mutate leads. Confirm operator identity/privacy contact and retention practices before enabling collection.

## Tests

```sh
npm run lint
npm run typecheck
npm test
npm run build
npm run test:e2e
```

Playwright tests use a separate local production server and fictional test submissions. See test configuration for port and adapter overrides. Never enable the development adapter in a hosted environment.

## Deploy

Use Vercel project `relaseal`; see [deployment guide](docs/DEPLOYMENT.md). `NEXT_PUBLIC_SITE_URL` defines canonical URLs. Enable Vercel Web Analytics in project settings. Optional PostHog requires explicit consent and stays inactive by default.

## What is real / demo

Navigation, interactive views, JSON export, validation, storage adapters and analytics instrumentation are implemented. All Northstar data and release-security results are fictional. Integrations, scanning, SBOM generation, compliance assessments and ENISA submissions do not run. No legal certification is offered.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Product and scope](docs/PRODUCT.md)
- [Official CRA sources and claim register](docs/CRA-SOURCES.md)
- [Business validation: paid pilots](docs/VALIDATION.md)
- [Deployment and environment](docs/DEPLOYMENT.md)
- [Verification evidence](docs/VERIFICATION.md)
- [Implementation change log](changes/2026-09-28-initial-public-version.md)

## Next

Find manufacturers, understand their release-evidence workflow, and agree a paid pilot. Integrations should follow a validated customer workflow, not precede one. Regulatory copy must remain sourced to current Commission, EUR-Lex and ENISA material.
