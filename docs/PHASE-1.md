# Phase 1 — Release Passport

**Promise:** evidence for every release, generated from the engineering workflow.

## Definition of done (from the brief) and status

| Step | Status | How |
| --- | --- | --- |
| Create workspace | ✅ | Sign-up (or invitation-only with `ALLOW_SIGNUP=false`) → organization |
| Create product | ✅ | Products → Add product |
| Connect GitHub | ✅ public repositories (no credentials) · ✅ GitHub App code path (needs App credentials to activate) | Product → Connect repository |
| Discover / select release | ✅ | Sync on connect, webhook `release` events, or Add release by tag |
| Attach / import SBOM | ✅ | Auto-import from release assets (≤ 50 MB) or upload (≤ 4 MB) |
| See components | ✅ | Components tab, server-side paginated, license breakdown |
| See vulnerability state | ✅ | OSV correlation per release; org-wide vulnerability → affected releases |
| Capture evidence | ✅ | Commit, release metadata, CI runs, checks, artifacts + digests, SBOM, scans, decisions, reviews, approvals, documents |
| Review release | ✅ | VEX decisions with justification, risk review, digest-bound approval |
| View diff | ✅ | Changes tab and product diff: commits, components, licenses, findings, decisions, checks, evidence shape |
| Generate Release Passport | ✅ | Passport page with completeness and digest |
| Export | ✅ | `relaseal.passport/v1` JSON (verifiable digest basis), CycloneDX 1.6 VEX, original SBOM, printable report (→ PDF) |
| Inspect audit trail | ✅ | Per-release and org audit log, hash chain verified on view |
| Without fake data | ✅ | Verified against `aquasecurity/trivy` (5 real releases, 8–41 CI runs, 34–80 checks, 47 assets, real SBOM, 17–71 OSV findings per release) |

## Plan that was executed

**P0 — vertical slice:** schema + RLS, auth/tenancy, GitHub public provider, release sync + collection, SBOM import, OSV scan, passport, completeness, digest, export. ✅
**P1 — review workflow:** VEX decisions, risk review, approvals, release diff, audit UI, search, org vulnerability view, GitHub App + webhooks + cron. ✅
**P2 — polish & hardening:** E2E, mobile, security review fixes, docs. ✅ (see `SECURITY.md` for review outcome)

## Founding-pilot onboarding (manual path)

1. Operator creates the customer's account (or enables sign-up temporarily) and organization; adds members with roles.
2. Create the product. If the repository is private and the GitHub App is not yet approved by the customer, use **Add release** with version + commit SHA (manual release) and **upload the SBOM**.
3. Attach security test reports and other documents as evidence (only fingerprints are stored).
4. Walk the customer through decisions → risk review → approval → export.

## Remaining Phase 1 gaps (honest)

- GitHub App flow is implemented and unit/route-tested but not exercised against a live App (needs credentials; see `DEPLOYMENT.md`).
- GitHub's own security signals (Dependabot / code-scanning alerts) are not ingested; OSV is the vulnerability source.
- Commit list in diffs is fetched live, not snapshotted as evidence.
- SBOM formats: JSON only (no CycloneDX XML / SPDX tag-value / SPDX 3).
- No email notifications; jobs run on request (`after()`) and once daily via Vercel Cron on Hobby plans (raise frequency on Pro).
