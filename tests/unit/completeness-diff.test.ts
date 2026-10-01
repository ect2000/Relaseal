import { test } from "node:test";
import assert from "node:assert/strict";
import { computeCompleteness, DEFAULT_REQUIREMENT_KEYS as REQUIREMENT_KEYS, REQUIREMENT_KEYS as ALL_KEYS, type ReleaseFacts } from "../../src/server/domain/completeness";
import { diffReleases, type ReleaseSnapshot } from "../../src/server/domain/diff";

const digest = "sha256:" + "a".repeat(64);
const empty: ReleaseFacts = {
  tagName: null,
  commitSha: null,
  builds: [],
  artifactsWithSha256: 0,
  sboms: [],
  latestScan: null,
  occurrences: [],
  securityChecks: [],
  securityTestDocuments: 0,
  latestRiskReview: null,
  latestApproval: null,
  currentDigest: digest,
};

test("completeness: empty release is 0% with every item missing", () => {
  const c = computeCompleteness(REQUIREMENT_KEYS, empty);
  assert.equal(c.percent, 0);
  assert.equal(c.required, 9);
  assert.ok(c.items.every((i) => i.state === "missing"));
});

test("completeness: full release is 100%; stale approval and open findings need attention", () => {
  const full: ReleaseFacts = {
    ...empty,
    tagName: "v1.0.0",
    commitSha: "f".repeat(40),
    builds: [{ conclusion: "success" }],
    artifactsWithSha256: 2,
    sboms: [{ id: "s1", status: "parsed", createdAt: new Date(1) }],
    latestScan: { sbomId: "s1", status: "completed" },
    occurrences: [{ status: "NOT_AFFECTED" }, { status: "FIXED" }],
    securityChecks: [{ conclusion: "success" }],
    latestRiskReview: { outcome: "acceptable" },
    latestApproval: { decision: "approved", passportDigest: digest },
  };
  assert.equal(computeCompleteness(REQUIREMENT_KEYS, full).percent, 100);

  const stale = computeCompleteness(REQUIREMENT_KEYS, { ...full, latestApproval: { decision: "approved", passportDigest: "sha256:" + "b".repeat(64) } });
  assert.equal(stale.items.find((i) => i.key === "approval")?.state, "attention");
  assert.equal(stale.percent, 88); // floor(8/9*100)

  const open = computeCompleteness(REQUIREMENT_KEYS, { ...full, occurrences: [{ status: "OPEN" }, { status: "FIXED" }] });
  assert.match(open.items.find((i) => i.key === "vulnerability_review")!.detail, /1 of 2/);

  const outdatedScan = computeCompleteness(REQUIREMENT_KEYS, {
    ...full,
    sboms: [...full.sboms, { id: "s2", status: "parsed", createdAt: new Date(2) }],
  });
  assert.equal(outdatedScan.items.find((i) => i.key === "vulnerability_snapshot")?.state, "attention");
});

test("completeness respects the product's configured requirements", () => {
  const c = computeCompleteness(["source", "sbom"], { ...empty, tagName: "v1", commitSha: "a".repeat(40) });
  assert.equal(c.required, 2);
  assert.equal(c.percent, 50);
});

const snap = (version: string, extra: Partial<ReleaseSnapshot>): ReleaseSnapshot => ({
  version,
  hasSbom: true,
  components: [],
  findings: [],
  checks: [],
  evidence: [],
  ...extra,
});

test("release diff: components, findings, checks", () => {
  const a = snap("v1", {
    components: [
      { identity: "npm:lodash", name: "lodash", version: "4.17.20", licenses: ["MIT"] },
      { identity: "npm:left-pad", name: "left-pad", version: "1.0.0", licenses: ["WTFPL"] },
      { identity: "npm:react", name: "react", version: "19.0.0", licenses: ["MIT"] },
    ],
    findings: [
      { vulnerabilityId: "GHSA-1", componentIdentity: "npm:lodash", componentVersion: "4.17.20", severity: "HIGH", status: "AFFECTED" },
      { vulnerabilityId: "GHSA-2", componentIdentity: "npm:react", componentVersion: "19.0.0", severity: "LOW", status: "OPEN" },
    ],
    checks: [{ name: "CodeQL", category: "security", conclusion: "failure" }],
  });
  const b = snap("v2", {
    components: [
      { identity: "npm:lodash", name: "lodash", version: "4.17.21", licenses: ["MIT"] },
      { identity: "npm:react", name: "react", version: "19.0.0", licenses: ["MIT"] },
      { identity: "npm:zod", name: "zod", version: "4.0.0", licenses: ["MIT"] },
    ],
    findings: [
      { vulnerabilityId: "GHSA-2", componentIdentity: "npm:react", componentVersion: "19.0.0", severity: "LOW", status: "NOT_AFFECTED" },
      { vulnerabilityId: "GHSA-3", componentIdentity: "npm:zod", componentVersion: "4.0.0", severity: "CRITICAL", status: "OPEN" },
    ],
    checks: [
      { name: "CodeQL", category: "security", conclusion: "success" },
      { name: "e2e", category: "test", conclusion: "success" },
    ],
  });
  const d = diffReleases(a, b);
  assert.deepEqual(d.components.added.map((c) => c.name), ["zod"]);
  assert.deepEqual(d.components.removed.map((c) => c.name), ["left-pad"]);
  assert.deepEqual(d.components.changed, [{ identity: "npm:lodash", name: "lodash", from: ["4.17.20"], to: ["4.17.21"] }]);
  assert.equal(d.components.unchanged, 1);
  assert.deepEqual(d.findings.introduced.map((f) => f.vulnerabilityId), ["GHSA-3"]);
  assert.deepEqual(d.findings.resolved.map((f) => f.vulnerabilityId), ["GHSA-1"]);
  assert.deepEqual(d.findings.statusChanged.map((s) => [s.from, s.to]), [["OPEN", "NOT_AFFECTED"]]);
  assert.deepEqual(d.checks.added.map((c) => c.name), ["e2e"]);
  assert.deepEqual(d.checks.changed, [{ name: "CodeQL", from: "failure", to: "success" }]);
});

test("release diff compares evidence by shape, not release-specific ids", () => {
  const ev = (type: string, id: string, title = type) => ({ type, source: "github", externalId: id, title, contentHash: "sha256:" + "0".repeat(64) });
  const d = diffReleases(
    snap("v1", { evidence: [ev("CI_RUN", "1"), ev("CI_RUN", "2"), ev("SBOM", "a"), ev("DOCUMENT", "x", "Pentest Q2")] }),
    snap("v2", { evidence: [ev("CI_RUN", "3"), ev("CI_RUN", "4"), ev("CI_RUN", "5"), ev("SBOM", "b"), ev("DOCUMENT", "y", "Pentest Q3")] }),
  );
  assert.deepEqual(d.evidence.byType, [{ type: "CI_RUN", from: 2, to: 3 }]);
  assert.deepEqual(d.evidence.documentsAdded, ["Pentest Q3"]);
  assert.deepEqual(d.evidence.documentsRemoved, ["Pentest Q2"]);
});

test("completeness: opt-in signed provenance", () => {
  assert.ok(ALL_KEYS.includes("provenance") && !(REQUIREMENT_KEYS as string[]).includes("provenance"), "not required by default");
  const item = (p?: ReleaseFacts["provenance"]) => computeCompleteness(["provenance"], { ...empty, provenance: p }).items[0];
  assert.equal(item().state, "missing");
  assert.equal(item({ verified: 1, matching: 1, mismatching: 0 }).state, "complete");
  assert.equal(item({ verified: 1, matching: 0, mismatching: 0 }).state, "attention");
  assert.match(item({ verified: 2, matching: 1, mismatching: 1 }).detail, /different commit/);
});
