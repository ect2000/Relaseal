# Relaseal

**Evidence for every release.** Relaseal turns repositories, CI runs, artifacts, SBOMs, vulnerability decisions and approvals into a verifiable Release Passport for every version a manufacturer ships, and maps that evidence onto the EU Cyber Resilience Act.

## What's in this repository

| Area | Path |
| --- | --- |
| Public site (landing, CRA explainer, fictional demo, pilot form) | `src/app/(page)`, `src/components` |
| Product workspace (`/app`) | `src/app/app/**` |
| Domain logic (pure, tested) | `src/server/domain`, `src/server/compliance` |
| Providers (GitHub, OSV, SBOM parsers) | `src/server/providers` |
| Services (evidence graph, compliance, incidents, API, events) | `src/server/services` |
| Database schema (SQL is the source of truth) | `db/migrations` |
| Public API v1 | `src/app/api/v1` |

## Quick start

```sh
npm ci
npm run db:local -- init        # local PostgreSQL on :54329 (needs PostgreSQL binaries on PATH)
cp .env.example .env.local      # set DATABASE_URL=postgres://relaseal@localhost:54329/relaseal and ALLOW_SIGNUP=true
npm run dev
```

Sign up at `/signup`, create a product, connect a public GitHub repository (for example `aquasecurity/trivy`) and open a release.

## Tests

```sh
npm run lint && npm run typecheck && npm test
TEST_DATABASE_URL=postgres://relaseal@localhost:54329/relaseal_test npm run test:integration
npm run build && E2E_DATABASE_URL=postgres://relaseal@localhost:54329/relaseal_e2e npm run test:e2e
```

## Documentation

- [Current-state audit (before this work)](docs/CURRENT-STATE-AUDIT.md)
- [Product](docs/PRODUCT.md) · [Roadmap](docs/ROADMAP.md)
- [Architecture](docs/ARCHITECTURE.md) · [Evidence model](docs/EVIDENCE-MODEL.md) · [Providers](docs/PROVIDERS.md)
- [Phase 1 — Release Passport](docs/PHASE-1.md) · [Phase 2 — CRA Control Center](docs/PHASE-2.md) · [Phase 3 — Compliance Cloud foundations](docs/PHASE-3.md)
- [Security](docs/SECURITY.md) · [Deployment](docs/DEPLOYMENT.md)
- [CRA sources and claim register](docs/CRA-SOURCES.md) · [Competitor analysis](docs/COMPETITOR-ANALYSIS.md)

Relaseal provides technical evidence and workflow support. It is not legal advice, not a notified body, and does not certify compliance.
