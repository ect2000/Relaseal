# Phase 3 — Product Compliance Cloud (foundations)

Goal: one Product Evidence Graph, many frameworks, open to the customer's toolchain.

## Delivered

**Compliance engine abstraction.** `src/server/compliance/types.ts` defines `FrameworkDef`, `RequirementDef`, `ControlDef` (with a deterministic `EvidenceRule`) and the workflow statuses. Tables `frameworks`, `requirements`, `controls`, `control_requirements` are synchronised from code (`ensureCatalog`). Controls are framework-independent ("SBOM maintained for every release", "Every finding has a recorded decision"); a framework only adds requirements and maps them to controls. Adding IEC 62443-4-1 or a sector framework requires no change to evidence collection. Per the brief, no second framework is implemented until a customer needs it. Org → Frameworks shows the catalogue and the control→requirement reuse.

**Public API v1** (Bearer `rsl_…` tokens, scopes `read`/`write`, hashed, expiring, revocable, 1000 req/h/token, actions attributed to the token in the audit log):

| Method | Path | Scope |
| --- | --- | --- |
| GET | `/api/v1/products` | read |
| GET | `/api/v1/products/{slug}/releases` | read |
| POST | `/api/v1/products/{slug}/releases` `{version, commitSha?, repository?}` | write |
| GET | `/api/v1/releases/{id}` (passport, `relaseal.passport/v1`) | read |
| GET | `/api/v1/releases/{id}/vex` (CycloneDX 1.6) | read |
| POST | `/api/v1/releases/{id}/sbom?filename=` (raw CycloneDX/SPDX JSON ≤ 4 MB) | write |
| GET | `/api/v1/vulnerabilities/{CVE\|GHSA…}` | read |

This makes Relaseal provider-agnostic today: GitLab CI, Jenkins, Azure Pipelines or Bitbucket Pipelines push releases and SBOMs without a native connector.

**Events and webhooks.** Transactional outbox (`outbound_events`, written in the same transaction as the change) for `release.created`, `release.approved`, `vulnerability.detected`, `vulnerability.decision_recorded`, `incident.created`, `support_period.expiring`. Deliveries are jobs: HTTPS only, DNS validated at connect time (no private/loopback/link-local/metadata addresses, so rebinding cannot bypass it), no redirects, 10 s timeout, `Relaseal-Signature: v1=HMAC_SHA256(secret, timestamp.body)`, retries with backoff, endpoint auto-disabled after 50 consecutive failures. Signing secrets are AES-256-GCM encrypted at rest.

**Search / query.** Global search (products, releases, commit SHAs, components, CVE/GHSA and aliases) and Ask Relaseal (graph questions with cited records).

## Not built (deliberately)

- Additional frameworks (demand-driven).
- Native GitLab/Bitbucket/Azure DevOps connectors (API covers intake; connectors follow pilot demand).
- SSO/SCIM, fine-grained RBAC, billing.
- Public API write operations beyond release/SBOM intake (decisions and approvals stay human, in the UI).
