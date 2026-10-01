import { test } from "node:test";
import assert from "node:assert/strict";
import { CRA, CRA_REQUIREMENTS } from "../../src/server/compliance/cra";
import { CONTROLS } from "../../src/server/compliance/controls";
import { evaluateControl, suggestStatus, type ProductFacts } from "../../src/server/compliance/evaluate";
import { evaluateScope } from "../../src/server/compliance/scope";
import { deadlines, STAGES } from "../../src/server/compliance/reporting";
import { computeSupport } from "../../src/server/domain/support";

test("catalogue integrity: unique ids, every control maps to known requirements", () => {
  const ids = new Set(CRA_REQUIREMENTS.map((r) => r.id));
  assert.equal(ids.size, CRA_REQUIREMENTS.length);
  assert.ok(CRA_REQUIREMENTS.length >= 60);
  for (const c of CONTROLS) for (const r of c.requirements) assert.ok(ids.has(r), `${c.id} → unknown ${r}`);
  // Every requirement is reachable from at least one control (automatic or manual).
  const covered = new Set(CONTROLS.flatMap((c) => c.requirements));
  for (const r of CRA_REQUIREMENTS) assert.ok(covered.has(r.id), `${r.id} has no control`);
  assert.equal(CRA.officialUrl, "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng");
  assert.equal(CRA_REQUIREMENTS.find((r) => r.id === "CRA-ART14-EW")?.appliesFrom, "2026-09-11");
  // No legal-compliance language in requirement text.
  for (const r of CRA_REQUIREMENTS) assert.doesNotMatch(`${r.title} ${r.description}`, /\b(compliant|certified)\b/i);
});

const facts = (over: Partial<ProductFacts> = {}): ProductFacts => ({
  now: new Date("2026-10-01T00:00:00Z"),
  latestRelease: null,
  supportedReleases: [],
  product: { securityContact: null, cvdPolicyUrl: null, intendedPurpose: "", manufacturerName: null },
  supportPolicy: null,
  risks: { approved: 0, total: 0 },
  technicalFile: { exists: false, approved: false, version: null },
  documents: [],
  scopeAssessment: null,
  incidents: { open: 0, total: 0, ownerAssigned: false },
  ...over,
});
const ctl = (id: string) => CONTROLS.find((c) => c.id === id)!;

test("controls: SBOM, freshness, support rationale, documents", () => {
  assert.equal(evaluateControl(ctl("CTL-SBOM"), facts()).state, "missing");
  const ev = (type: string, daysAgo: number) => ({ id: type, type, title: type, capturedAt: new Date(Date.parse("2026-10-01") - daysAgo * 86_400_000), normalized: {}, releaseVersion: "v1" });
  const withRelease = facts({ latestRelease: { version: "v1", items: { vulnerability_review: "attention" }, evidence: [ev("SBOM", 1), ev("VULNERABILITY_SCAN", 45)] } });
  assert.equal(evaluateControl(ctl("CTL-SBOM"), withRelease).state, "satisfied");
  const mon = evaluateControl(ctl("CTL-VULN-MONITORING"), withRelease);
  assert.equal(mon.state, "partial");
  assert.match(mon.detail, /45 days old/);
  assert.equal(evaluateControl(ctl("CTL-VULN-TRIAGE"), withRelease).state, "partial");
  assert.equal(evaluateControl(ctl("CTL-SECURITY-TESTING"), withRelease).state, "manual", "item not in policy");

  const short = facts({ supportPolicy: { supportStart: "2026-01-01", supportEnd: "2028-01-01", rationale: "", endDatePublished: false } });
  assert.match(evaluateControl(ctl("CTL-SUPPORT-PERIOD"), short).detail, /under five years/);
  const justified = facts({ supportPolicy: { supportStart: "2026-01-01", supportEnd: "2028-01-01", rationale: "Expected use time of the hardware is two years (consumer replacement cycle).", endDatePublished: true } });
  assert.equal(evaluateControl(ctl("CTL-SUPPORT-PERIOD"), justified).state, "satisfied");
  assert.equal(evaluateControl(ctl("CTL-SUPPORT-DISCLOSURE"), justified).state, "satisfied");

  const docs = facts({ documents: [{ id: "d", type: "DOCUMENT", title: "Advisory", capturedAt: new Date(), normalized: { kind: "advisory" }, releaseVersion: null }] });
  assert.equal(evaluateControl(ctl("CTL-ADVISORIES"), docs).state, "satisfied");
  assert.equal(evaluateControl(ctl("CTL-DESIGN-EVIDENCE"), docs).state, "manual");
});

test("suggested requirement status never claims more than the evidence", () => {
  const r = (state: "satisfied" | "partial" | "missing" | "manual") => ({ controlId: "x", state, detail: "", evidence: [], freshestAt: null });
  assert.equal(suggestStatus([r("satisfied"), r("satisfied")], 0), "EVIDENCE_AVAILABLE");
  assert.equal(suggestStatus([r("satisfied"), r("missing")], 0), "IN_PROGRESS");
  assert.equal(suggestStatus([r("manual")], 0), "NOT_ASSESSED");
  assert.equal(suggestStatus([r("manual")], 2), "EVIDENCE_AVAILABLE");
});

test("scope assistant outcomes and references", () => {
  const yes = { digital: "yes", market: "yes", commercial: "yes", saas_only: "no", sector_excluded: "no", defence: "no" } as const;
  const likely = evaluateScope({ answers: { ...yes }, categories: [] });
  assert.equal(likely.outcome, "LIKELY_RELEVANT");
  assert.ok(likely.findings.every((f) => f.references.length > 0));
  assert.equal(evaluateScope({ answers: { ...yes, sector_excluded: "yes" }, categories: [] }).outcome, "MANUAL_REVIEW_REQUIRED");
  assert.equal(evaluateScope({ answers: { ...yes, saas_only: "yes" }, categories: [] }).outcome, "POTENTIALLY_RELEVANT");
  assert.equal(evaluateScope({ answers: { ...yes, market: "unsure" }, categories: [] }).outcome, "UNCLEAR");
  assert.equal(evaluateScope({ answers: { ...yes, digital: "no" }, categories: [] }).outcome, "LIKELY_NOT_RELEVANT");
  const vpn = evaluateScope({ answers: { ...yes }, categories: ["I-5"] });
  assert.equal(vpn.outcome, "MANUAL_REVIEW_REQUIRED");
  assert.ok(vpn.findings.some((f) => /important class I/.test(f.conclusion)));
  const legacy = evaluateScope({ answers: { ...yes, placed_before_2027: "yes" }, categories: [] });
  assert.ok(legacy.findings.some((f) => f.references.some((r) => r.label === "Art 69(3)")));
});

test("Article 14 deadlines", () => {
  const aware = new Date("2026-10-01T10:00:00Z");
  const v = deadlines({ kind: "actively_exploited_vulnerability", awareAt: aware, correctiveMeasureAt: null, notificationSubmittedAt: null });
  assert.equal(v[0].due?.toISOString(), "2026-10-02T10:00:00.000Z");
  assert.equal(v[1].due?.toISOString(), "2026-10-04T10:00:00.000Z");
  assert.equal(v[2].due, null);
  const v2 = deadlines({ kind: "actively_exploited_vulnerability", awareAt: aware, correctiveMeasureAt: new Date("2026-10-05T00:00:00Z"), notificationSubmittedAt: null });
  assert.equal(v2[2].due?.toISOString(), "2026-10-19T00:00:00.000Z");
  const inc = deadlines({ kind: "severe_incident", awareAt: aware, correctiveMeasureAt: null, notificationSubmittedAt: new Date("2026-10-03T09:00:00Z") });
  assert.equal(inc[2].due?.toISOString(), "2026-11-03T09:00:00.000Z");
  assert.equal(inc[0].reference, "Art 14(4)(a)");
  assert.deepEqual(deadlines({ kind: "vulnerability_case", awareAt: aware, correctiveMeasureAt: null, notificationSubmittedAt: null }), []);
  assert.ok(STAGES.actively_exploited_vulnerability[1].fields.some((f) => f.key === "user_measures" && f.required));
});

test("support lifecycle rules", () => {
  const rel = (version: string, supportEnd: string | null = null) => ({ id: version, version, publishedAt: null, supportEnd });
  const releases = [rel("v1.0.0"), rel("v1.1.0"), rel("v2.0.0"), rel("v2.1.0"), rel("v2.2.0-rc.1")];
  const policy = { supportStart: "2026-01-01", supportEnd: "2031-01-01", releaseRule: "latest_minor_per_major" as const };
  const s = computeSupport(policy, releases, "2026-10-01");
  assert.deepEqual(s.filter((x) => x.supported).map((x) => x.version).sort(), ["v1.1.0", "v2.1.0"]);
  assert.deepEqual(computeSupport({ ...policy, releaseRule: "latest_only" }, releases, "2026-10-01").filter((x) => x.supported).map((x) => x.version), ["v2.1.0"]);
  assert.ok(computeSupport({ ...policy, releaseRule: "all" }, releases, "2032-01-01").every((x) => !x.supported));
  const explicit = computeSupport({ ...policy, releaseRule: "explicit" }, [rel("v1.0.0", "2027-01-01"), rel("v0.9.0", "2026-01-01")], "2026-10-01");
  assert.deepEqual(explicit.filter((x) => x.supported).map((x) => x.version), ["v1.0.0"]);
  assert.ok(computeSupport(null, releases, "2026-10-01").every((x) => !x.supported));
});
