# Initial brief coverage

| Brief area                  | Implementation / status                                                                                                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Inspect existing repository | Empty repository; no existing work overwritten; GitHub remote retained                                                                                                               |
| Official CRA research       | Claim register includes dates, scope, remote processing, Article 13/14, Annexes and SRP; retrieval limits recorded                                                                   |
| Stack                       | Next 16.3.6, React 19.3.0, TypeScript 6, Tailwind 4.3; pinned resolved dependency tree in lockfile                                                                                   |
| Brand / design              | Relaseal wordmark, layered icon, graphite/blue palette, HTML product visuals                                                                                                         |
| Landing                     | Requested hero, timeline, scattered evidence, three steps, passport, diff, SBOM, vulnerability, incident, evidence mapping, categories, comparison, pilot, FAQ, footer               |
| Release Passport            | Six tabs, sample metadata, evidence completeness, JSON export; no compliance score                                                                                                   |
| Demo workspace              | Overview, Products, Releases, SBOM, Vulnerabilities, Evidence, Incidents, CRA, Settings; browser history and mobile navigation                                                       |
| Products/releases           | Three fictional products; three browsable Agent releases out of 14 scenario releases; other products have summary details                                                            |
| Evidence                    | Nine representative objects from a 27-record scenario; timestamps, source, ID, status                                                                                                |
| Reporting package           | Native accessible dialog with affected scope, timeline, assessment, mitigation, evidence and approval; official portal link only                                                     |
| Pilot                       | Validated form and real local persistence tested; Supabase adapter/migration implemented; production collection blocked until credentials and operator identity/contact are supplied |
| Scanner teaser              | Product URL forwarded to source-tagged pilot request; no analysis or invented result; full pilot details collected                                                                   |
| Pricing                     | Private pilot pricing, no invented amounts                                                                                                                                           |
| Privacy/imprint             | No fabricated entity/address. Configurable actual operator details and transparent pending status                                                                                    |
| SEO                         | Titles, descriptions, canonicals, OpenGraph, Twitter metadata, schema, robots and sitemap; demo/thank-you noindex                                                                    |
| Analytics                   | Vercel Web Analytics enabled, pageview and custom event HTTP 200 observed; nine named events instrumented; optional PostHog consent-gated                                            |
| UTM                         | Source, medium, campaign, content and external referrer origin; preserved across internal full navigation                                                                            |
| Security                    | Server validation, body size limit, same-origin check, honeypot, service-only Supabase access, atomic SQL rate limiting, CSP and other headers                                       |
| Tests                       | Lint/typecheck/build; 4 unit tests; 5 E2E tests covering forms, storage, navigation, responsive behavior, routes and failure paths                                                   |
| Visual QA                   | Desktop/mobile landing, demo and reporting dialog reviewed; seven requested widths checked; centered dialog corrected after screenshot review                                        |
| Vercel                      | Public deployment and protected preview verified; exact status in VERIFICATION                                                                                                       |
| Git                         | Coherent initial implementation and documentation commits; no force push/history deletion                                                                                            |
| Documentation               | README, `/docs` index and detailed documents, `/changes` implementation record                                                                                                       |
| Business validation         | Paid pilots primary metric; prospect/interview/paid-offer experiments                                                                                                                |

## Not implemented, as requested

No crawler, CRM, outreach engine, automated emails, OAuth, GitHub App, ingestion, SBOM generator, CVE scanner, VEX engine, ENISA API, billing, SSO, enterprise RBAC, workers, microservices or Kubernetes.

## Dependencies that code cannot resolve

Production Supabase project + migration + credential; publishable operator identity and privacy contact; owner review of applicable legal notices and processor terms. No real prospect data was used in tests. No database production persistence claim is made without that setup.
