# Product

**Relaseal — evidence for every release.** Release-centric evidence infrastructure for software and connected-product manufacturers. CRA is the first framework.

## What is real (works against real data)

- Accounts with optional TOTP two-factor authentication and an organization 2FA policy; organizations, roles (Owner, Admin, Security, Engineer, Viewer), invitations.
- Email notifications (when configured) for critical/high findings, incidents, Article 14 deadline reminders and support expiry; per-organization opt-out.
- Products, repositories (GitHub public repos without credentials; private via GitHub App once configured), releases (discovered, by tag, manual, or via API).
- Evidence capture per release: commit/tag, GitHub release metadata, Actions runs, check runs (security/test classified), release assets with SHA-256 digests (GitHub-reported or computed), SBOM assets.
- SBOM import (CycloneDX/SPDX JSON) with component explorer and licence breakdown; OSV.dev correlation; daily rescans.
- VEX decisions with history; release risk review; approvals bound to the passport digest; completeness; release diff; JSON / CycloneDX VEX / SBOM / printable exports with independently verifiable digest.
- Phase 2: product profile, support lifecycle, scope assistant, CRA requirement map with control evaluation and evidence linking, risk register, Annex VII technical file, Article 14 incident cases and report drafts.
- Phase 3: public API with scoped tokens, signed webhooks, framework catalogue, Ask Relaseal.
- Hash-chained, append-only audit log.

Verified end to end on `aquasecurity/trivy` (5 releases: CI runs, checks, 47 assets, SBOM, 17–78 OSV findings per release).

## Demo (fictional, isolated)

`/demo` remains the fictional Northstar Devices GmbH walkthrough. It is client-side only, never touches the database and is labelled as demo data.

## Planned (not available)

Native GitLab/Bitbucket/Azure DevOps connectors, SSO, additional frameworks, AI-drafted documentation. See `ROADMAP.md`.

## Language rules

Use: evidence completeness, Release Passport, evidence graph, affected releases, review required, evidence available, technical file. Never: "compliant", "certified", "compliance score". Relaseal is not a notified body and does not certify conformity.

## Founding pilot

Product mapping, repository connection, SBOM baseline, Release Passports for several releases, vulnerability decisions, CRA evidence-gap review using the requirement map, Article 14 workflow preparation. Pricing is discussed directly; no amounts are published.
