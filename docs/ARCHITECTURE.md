# Architecture

## Scope

One Next.js App Router application, TypeScript, React, Tailwind CSS 4 and a custom CSS design system. Lucide supplies small SVG icons. No scanner, repository ingestion, account system, billing, email automation or ENISA integration.

## Rendering and boundaries

- Server layout provides metadata, Vercel Web Analytics and shared styling.
- Landing, Release Passport and demo are interactive React client components.
- Demo entities live in `src/lib/demo-data.ts`. Workspace navigation records query parameters and supports browser back/forward. Release tabs use ARIA tab semantics and arrow keys.
- Pilot route is dynamic; it inspects server-side storage availability. `/api/leads` accepts JSON from the same origin only.
- `LeadRepository` has Supabase and local development adapters. Supabase service credentials exist exclusively in server modules. `.data` is ignored by Git; Vercel cannot use that adapter.
- Supabase rate limiting is atomic across serverless instances through a restricted SQL function. Development uses an in-process limiter. Five attempts per hourly IP-derived bucket; daily hashing rotation means a boundary can reset a bucket. No raw IP is stored by application code.
- Request validation uses Zod; unknown fields are stripped. URLs are validated but never fetched. Redirect target is fixed to `/thank-you`. React escapes untrusted display text. Body is streamed with a 16 KiB cap.
- Analytics events exclude form contents. Optional PostHog is consent-gated, inactive by default, and restricted to its EU/US ingestion hosts.

## Routes

| Route                         | Purpose                                                    |
| ----------------------------- | ---------------------------------------------------------- |
| `/`                           | Landing, source-linked timeline, interactive passport, CTA |
| `/demo`                       | Nine navigable sample workspace screens                    |
| `/pilot`                      | Pilot / scanner-interest lead form                         |
| `/api/leads`                  | Server-only validation, rate limit, persistence            |
| `/thank-you`                  | Successful request destination                             |
| `/cra`                        | Official-source regulatory context                         |
| `/privacy`, `/imprint`        | Honest pilot-stage notices, configured operator details    |
| `/robots.txt`, `/sitemap.xml` | Search discovery                                           |
| `/opengraph-image`            | Generated social image                                     |

## Design system

Graphite background, cool pale blue accent, fine borders, restrained rounded corners. System sans and monospace typography avoid external font requests. Product evidence is the dominant visual, built in HTML/CSS. No stock images or government-style seal.

Hero entrance, progress reveal, sticky header and hover/tab/dialog transitions respect reduced motion. Mobile workspace sidebar becomes a drawer; wide tables have bounded horizontal scroll. Native dialog provides focus containment, escape dismissal and focus restoration.

## Future seams

ReleasePassport describes the current record shape. Future ingestion should populate a domain model containing SBOM, VEX, tests, approvals, support information and evidence references. Do not treat exported demo JSON as a regulated evidence format or cryptographic attestation. Add provider interfaces only when an actual integration needs one; no unused provider framework was introduced.

## Security limits

Public demo has no authentication requirement because it contains only fictional data. CSP permits inline scripts/styles for Next rendering; it forbids framing and objects. No claim of a penetration test or security certification. SQL migration must be applied before enabling Supabase. Operator must set retention procedures and review provider processing terms before collecting personal data.
