import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalize, contentDigest } from "../../src/server/domain/canonical";
import { compareVersions, previousRelease, sortReleases } from "../../src/server/domain/versions";
import { componentIdentity, parsePurl } from "../../src/server/domain/purl";
import { classifyCheck } from "../../src/server/domain/checks";
import { normalizeDecision, DecisionError } from "../../src/server/domain/vex";
import { can } from "../../src/server/domain/roles";
import { digestBasis, passportDigest } from "../../src/server/domain/passport";

test("canonicalize sorts keys, drops undefined and is whitespace-free", () => {
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"], c: undefined }), '{"a":[true,null,"x"],"b":1}');
  assert.equal(canonicalize({ z: { y: 2, x: 1 } }), '{"z":{"x":1,"y":2}}');
  assert.equal(canonicalize(new Date("2026-01-01T00:00:00Z")), '"2026-01-01T00:00:00.000Z"');
  assert.throws(() => canonicalize(NaN));
  assert.equal(contentDigest({ a: 1, b: 2 }), contentDigest({ b: 2, a: 1 }));
  assert.match(contentDigest({}), /^sha256:[0-9a-f]{64}$/);
});

test("semver ordering handles v-prefix, prereleases and non-semver fallback", () => {
  assert.ok(compareVersions("v1.10.0", "v1.9.9") > 0);
  assert.ok(compareVersions("1.0.0-rc.1", "1.0.0") < 0);
  assert.ok(compareVersions("1.0.0-alpha", "1.0.0-beta") < 0);
  assert.ok(compareVersions("1.0.0-rc.2", "1.0.0-rc.10") < 0);
  const rows = [
    { version: "v3.8.10", publishedAt: null },
    { version: "v3.8.12", publishedAt: null },
    { version: "v3.8.11", publishedAt: null },
  ];
  assert.deepEqual(sortReleases(rows).map((r) => r.version), ["v3.8.12", "v3.8.11", "v3.8.10"]);
  assert.equal(previousRelease(rows, "v3.8.12")?.version, "v3.8.11");
  assert.equal(previousRelease(rows, "v3.8.10"), undefined);
});

test("purl parsing and identity", () => {
  assert.deepEqual(parsePurl("pkg:npm/%40scope/pkg@1.2.3"), { type: "npm", namespace: "@scope", name: "pkg", version: "1.2.3" });
  assert.deepEqual(parsePurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"), {
    type: "maven",
    namespace: "org.apache.logging.log4j",
    name: "log4j-core",
    version: "2.14.1",
  });
  assert.equal(parsePurl("not-a-purl"), null);
  assert.equal(parsePurl("pkg:npm"), null);
  assert.equal(componentIdentity({ type: "pypi", name: "Foo_Bar" }), "pypi:foo-bar");
  assert.equal(componentIdentity({ type: "npm", namespace: "@Scope", name: "X" }), "npm:@scope/x");
});

test("check classification is deterministic", () => {
  assert.equal(classifyCheck("CodeQL", "GitHub Code Scanning"), "security");
  assert.equal(classifyCheck("Analyze (javascript)", "CodeQL"), "security");
  assert.equal(classifyCheck("unit tests"), "test");
  assert.equal(classifyCheck("build-linux"), "build");
  assert.equal(classifyCheck("lint"), "other");
});

test("VEX decisions enforce justification, statements and roles", () => {
  assert.throws(() => normalizeDecision({ status: "NOT_AFFECTED", statement: "Not reachable from our code" }, "SECURITY"), DecisionError);
  const d = normalizeDecision(
    { status: "NOT_AFFECTED", justification: "vulnerable_code_not_in_execute_path", statement: "Only the parser is used; vulnerable path unused." },
    "SECURITY",
  );
  assert.equal(d.vexStatus, "not_affected");
  assert.equal(d.impactStatement?.startsWith("Only"), true);
  assert.throws(() => normalizeDecision({ status: "ACCEPTED_RISK", statement: "Low impact, fix next sprint" }, "ENGINEER"), /Only Security/);
  assert.throws(() => normalizeDecision({ status: "UNDER_REVIEW", statement: "Looking into it now" }, "VIEWER"), DecisionError);
  assert.throws(() => normalizeDecision({ status: "AFFECTED", statement: "short" }, "ENGINEER"), /at least 10/);
  assert.throws(() => normalizeDecision({ status: "AFFECTED", statement: "Upgrade planned in 3.9", ticketUrl: "javascript:alert(1)" }, "ENGINEER"), /http/);
  assert.equal(normalizeDecision({ status: "ACCEPTED_RISK", statement: "Documented risk acceptance" }, "OWNER").vexStatus, "affected");
});

test("role matrix", () => {
  assert.equal(can("VIEWER", "product.write"), false);
  assert.equal(can("ENGINEER", "release.approve"), false);
  assert.equal(can("SECURITY", "release.approve"), true);
  assert.equal(can("ADMIN", "org.manage"), true);
});

test("passport digest ignores approvals and order, reacts to content", () => {
  const ev = [
    { type: "SBOM", source: "upload", externalId: "a", contentHash: "sha256:" + "1".repeat(64) },
    { type: "CI_RUN", source: "github", externalId: "9", contentHash: "sha256:" + "2".repeat(64) },
  ];
  const base = { productId: "p", version: "v1", tag: "v1", commit: "c".repeat(40) };
  const d1 = passportDigest(digestBasis({ ...base, evidence: ev }));
  const d2 = passportDigest(
    digestBasis({ ...base, evidence: [...ev].reverse().concat({ type: "APPROVAL", source: "relaseal", externalId: "x", contentHash: "sha256:" + "3".repeat(64) }) }),
  );
  assert.equal(d1, d2);
  const d3 = passportDigest(digestBasis({ ...base, evidence: [{ ...ev[0], contentHash: "sha256:" + "4".repeat(64) }, ev[1]] }));
  assert.notEqual(d1, d3);
});

test("passport digest covers the evidence policy", () => {
  const base = { productId: "p", version: "v1", tag: "v1", commit: null, evidence: [] };
  assert.notEqual(
    passportDigest(digestBasis({ ...base, policy: ["sbom", "approval"] })),
    passportDigest(digestBasis({ ...base, policy: ["sbom"] })),
  );
  assert.equal(
    passportDigest(digestBasis({ ...base, policy: ["sbom", "approval"] })),
    passportDigest(digestBasis({ ...base, policy: ["approval", "sbom"] })),
  );
});
