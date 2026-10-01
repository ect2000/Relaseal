# Evidence model

Source of truth: `db/migrations/*.sql`. Typed mirror: `src/server/db/schema.ts` (drift is caught by `tests/integration/phase1.test.ts`).

```
organizations ─┬─ memberships ── users ── sessions
               └─ products ─┬─ repositories ── provider_connections
                            └─ releases ─┬─ builds (CI runs)
                                         ├─ check_runs (classified: security/test/build/other)
                                         ├─ artifacts ── artifact_hashes (provider_reported | computed | user_supplied)
                                         ├─ sboms ── sbom_documents (verbatim original)
                                         │     └─ sbom_components ── component_versions ── components
                                         ├─ vulnerability_scans
                                         ├─ vulnerability_occurrences ── vulnerabilities (public OSV catalogue)
                                         │     └─ vulnerability_decisions (append-only VEX history)
                                         ├─ risk_reviews (append-only)
                                         ├─ approvals (append-only, bound to passport digest)
                                         ├─ passport_records (approved/exported digests + basis)
                                         └─ evidence ── evidence_links (evidence ↔ any entity)
audit_events (hash-chained, append-only) · jobs · webhook_deliveries · auth_rate_limits
```

## Evidence record

| Field | Meaning |
| --- | --- |
| `type` | SOURCE_SNAPSHOT, RELEASE_METADATA, CI_RUN, ARTIFACT, CHECK_RUN, SBOM, VULNERABILITY_SCAN, VULNERABILITY_DECISION, RISK_REVIEW, APPROVAL, DOCUMENT, NOTE |
| `source`, `source_type` | System and object kind (`github`/`github_actions_run`, `osv`/`vulnerability_query`, `relaseal`/`vex_decision`, `upload`/`security_test`) |
| `external_id` | Identifier in the source (run id, commit SHA, SBOM SHA-256, occurrence id) |
| `source_url`, `source_timestamp` | Where and when it happened at the source |
| `captured_at`, `captured_by` | When Relaseal recorded it, and who (null = system) |
| `normalized` | Provider-independent JSON content |
| `content_hash` | `sha256:` of the canonical form of `normalized` |
| `status`, `superseded_by` | `active` or `superseded`; history is never overwritten |

`evidence_links` attaches one record to several entities (release, product, build, artifact, SBOM, occurrence, decision…), which is what lets Phase 2 map the same evidence to CRA requirements without re-uploading it.

## Identity rules

- **Component identity** is the version-less purl (`npm:@scope/name`, `pypi:foo-bar` normalised per purl-spec); components without a purl use `unknown:<name>`. This is what diffs and "which releases contain X" key on.
- **Release identity** is `(product, version)`; for repository releases `version = tag`.
- **Finding identity** is `(release, component_version, vulnerability)`. OSV records that alias each other are collapsed into one finding.

## Vulnerability workflow

`OPEN → UNDER_REVIEW → AFFECTED | NOT_AFFECTED | FIXED | ACCEPTED_RISK` (any transition allowed, each recorded).

| Status | VEX (OpenVEX / CycloneDX) | Requires |
| --- | --- | --- |
| UNDER_REVIEW | under_investigation / in_triage | statement |
| AFFECTED | affected / exploitable | action statement |
| NOT_AFFECTED | not_affected / not_affected | justification + impact statement; Security/Admin/Owner |
| FIXED | fixed / resolved | statement |
| ACCEPTED_RISK | affected / exploitable + `will_not_fix` | statement; Security/Admin/Owner |

Every decision stores actor, timestamp, reason, optional ticket link, the previous decision id, and produces evidence + an audit event.

## Evidence completeness

For each requirement configured on the product (default: all nine): `complete`, `missing` or `attention`. `percent = floor(complete / required × 100)`; `attention` does not count. Definitions live in `src/server/domain/completeness.ts` and are shown verbatim in the UI. This is Relaseal's technical metric, never a compliance score.

## Retention

No DELETE privilege exists for the application role on any tenant table. Superseded evidence, decision history, risk reviews, approvals and audit events are retained indefinitely. Organization deletion (cascade) is an operator action outside the application.
