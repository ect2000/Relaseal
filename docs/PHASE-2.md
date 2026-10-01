# Phase 2 — CRA Control Center

Turns release evidence into a product-level CRA workspace. Built framework-generic (see `PHASE-3.md`): CRA is data, not code paths.

## Delivered

| Capability | Where | Notes |
| --- | --- | --- |
| Product inventory | Product → Profile & support | Intended purpose, manufacturer, security contact, CVD policy URL, markets, distribution, remote data processing, variants |
| Support lifecycle | Profile & support | Versioned support policy (start, end, update policy, rationale, end-date-published, release rule), per-release overrides, computed supported releases. Records the manufacturer's decision; does not determine it |
| Scope assistant | Product → Scope | Inspectable rules (`compliance/scope.ts`, version `cra-scope-2026-10-01`), outcomes LIKELY_RELEVANT / POTENTIALLY_RELEVANT / UNCLEAR / MANUAL_REVIEW_REQUIRED / LIKELY_NOT_RELEVANT, every finding cites provisions and flags what needs confirmation; reviewable with digest-bound approval |
| Requirements engine | Product → Compliance map; Org → Compliance | 61 CRA requirements seeded from `CRA-SOURCES.md`; 20 reusable controls with deterministic evidence rules; workflow statuses NOT_ASSESSED / IN_PROGRESS / EVIDENCE_AVAILABLE / REVIEW_REQUIRED / NOT_APPLICABLE_WITH_REASON (reason mandatory); owner, notes, review date, full history |
| Evidence mapping | Compliance map | Phase 1 evidence reused automatically by controls; any product/release evidence can be linked to a requirement (unlink audited); evidence-based status suggestion, never auto-set |
| Risk assessment | Product → Risks | Asset, threat, scenario, impact/likelihood (organization methodology, 1–5), existing controls, mitigation, treatment, residual, owner, related Annex I Part I requirements; immutable revisions; approval binds to a revision digest; new revision returns to draft |
| Technical file | Product → Technical file | Annex VII structure; paragraphs generated deterministically from Relaseal data, each citing its source; open gaps listed; human text per section; immutable versions with digest; approval; printable version. No AI-generated prose by default |
| Incident workflow | Org → Incidents | Case types: actively exploited vulnerability, severe incident, vulnerability case; affected releases auto-linked from findings; live Article 14 deadlines with references; timeline including SRP submissions and corrective measures; report drafts per stage prefilled from the evidence graph; approvals; JSON reporting package. No external submission (ENISA SRP has no API at initial release) |
| Human approval | Everywhere consequential | `decision_approvals` for risk revisions, technical file versions, incident reports, scope assessments; VEX not-affected/accepted-risk restricted to Security/Admin/Owner; release approvals bound to passport digest |
| AI assistant | Org → Ask Relaseal | Deterministic retrieval answers with cited records; optional AI drafts (Anthropic adapter) constrained to retrieved records, citations validated, stored as drafts in `ai_analyses` and audited |

## Definition of done (brief) — status

A manufacturer can manage products, releases, SBOMs, vulnerabilities, VEX, risks, support periods, map evidence, manage CRA requirements, maintain technical documentation, run incident workflows, prepare reporting packages and inspect complete audit history — **yes**, all present, verified by `tests/integration/phase2.test.ts` and visual QA. Relaseal never presents itself as a certification body; statuses describe workflow.

## Known gaps

- Scope rules do not encode the technical descriptions of Implementing Regulation (EU) 2025/2392; category matches always route to manual review.
- Commission guidance C(2026) 5252 was not read in full; scope and support-period copy cites the Regulation only.
- Technical file export is printable HTML (PDF via browser), not DOCX.
- No separation-of-duties rule yet (the same Security user can draft and approve).
- No email/Slack notifications for deadlines (webhooks exist; see Phase 3).
