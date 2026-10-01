# Roadmap

Business priority: **a paying founding pilot**. Items are ordered by what unblocks or strengthens a pilot.

## Now (before / during the first pilot)

| # | Item | Why |
| --- | --- | --- |
| 1 | Provision production Postgres (Supabase EU), set `DATABASE_URL`, `APP_SECRET`, `CRON_SECRET`, run migrations, deploy | Product exists only locally until then |
| 2 | Register the GitHub App (permissions in `PROVIDERS.md`) and set its six variables | Private repositories and automatic capture on every release |
| 3 | Onboard pilot #1 manually (`PHASE-1.md` → founding-pilot path); keep sign-up invitation-only | Validate the passport with a real release |
| 4 | Configure email (`RESEND_API_KEY`, `EMAIL_FROM`) — notifications for critical findings, new incidents, Article 14 deadline reminders and support expiry are implemented | Pilots will not watch a dashboard |
| 5 | GitHub sign-in (TOTP MFA and org MFA policy are implemented) | Lower friction for engineering teams |

## Next

- ~~Native GitLab provider; Bitbucket after.~~ Shipped: GitLab, Bitbucket Cloud/Data Center, Azure DevOps, Gitea/Forgejo, GitHub Enterprise Server (see PROVIDERS.md).
- GitHub security signals: Dependabot and code-scanning alerts as vulnerability/test evidence (read-only App permissions).
- Snapshot commit lists and release notes as evidence (currently fetched live in the diff).
- `release_summaries` materialised table for large products; object storage for raw SBOMs.
- CycloneDX XML / SPDX tag-value / SPDX 3.0 parsing.
- Separation-of-duties option (approver ≠ reviewer) per product.
- Passport signing (Sigstore or KMS) and RFC 3161 timestamps if customers need third-party verifiability.
- AI drafting for technical-file sections (drafts only, citation-validated, approval required).

## Later (demand-driven)

- Second framework (candidate: IEC 62443-4-1 secure development evidence) using existing controls.
- Customer-facing trust page: publish selected passport data, VEX and support periods.
- SSO/SCIM, billing, data residency options.

## Explicitly not planned

Blockchain anchoring; automated legal determinations or "compliance scores"; automatic submission to ENISA (no official API).
