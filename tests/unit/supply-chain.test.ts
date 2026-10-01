import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { matchKeys, parseScannerReport, ScannerFormatError } from "../../src/server/providers/scanners";
import { snappyDecompress } from "../../src/server/supplychain/snappy";
import { matchClaims, readClaims, unwrapBundle, BundleFormatError } from "../../src/server/supplychain/attestation";
import { parseImageRef } from "../../src/server/supplychain/oci";
import { ciTemplates } from "../../src/server/ci/templates";

const fx = (p: string) => readFileSync(new URL(`../fixtures/${p}`, import.meta.url));

test("scanner reports: Trivy, Grype, Snyk and Dependency-Track normalize to the same finding", () => {
  for (const [file, tool, id] of [
    ["trivy.json", "trivy", "CVE-2021-44228"],
    ["grype.json", "grype", "GHSA-jfh8-c2jp-5v3q"],
    ["snyk.json", "snyk", "CVE-2021-44228"],
    ["dependency-track.json", "dependency-track", "CVE-2021-44228"],
  ] as const) {
    const r = parseScannerReport(fx(`scanners/${file}`).toString());
    assert.equal(r.tool, tool, file);
    const f = r.findings.find((x) => x.record.id === id)!;
    assert.ok(f, `${file}: ${id}`);
    assert.equal(f.record.severity, "CRITICAL", file);
    assert.equal(f.version, "2.14.1");
    const aliases = new Set([f.record.id, ...f.record.aliases]);
    assert.ok(aliases.has("CVE-2021-44228") && aliases.has("GHSA-jfh8-c2jp-5v3q"), `${file} keeps both ids: ${[...aliases]}`);
    assert.ok(matchKeys(f).includes("nv:log4j-core@2.14.1"), `${file} matches SBOM name log4j-core`);
  }
  const trivy = parseScannerReport(fx("scanners/trivy.json").toString());
  assert.equal(trivy.toolVersion, "0.58.0");
  assert.deepEqual(trivy.findings[0].record.fixedVersions, ["2.15.0", "2.12.2"]);
  assert.match(trivy.findings[0].record.cvssVector!, /^CVSS:3\.1/);
  assert.ok(matchKeys(trivy.findings[0]).includes("purl:pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"));
  assert.throws(() => parseScannerReport("{\"foo\":1}"), ScannerFormatError);
  assert.throws(() => parseScannerReport("not json"), /not valid JSON/);
});

test("snappy: decompresses GitHub's .json.sn bundles; rejects corrupt input", () => {
  const out = Buffer.from(snappyDecompress(fx("github-provenance.json.sn"))).toString("utf8");
  assert.equal(JSON.parse(out).mediaType, "application/vnd.dev.sigstore.bundle.v0.3+json");
  assert.throws(() => snappyDecompress(Uint8Array.from([0x05, 0x10, 0x61])), /Truncated|Length/);
  assert.throws(() => snappyDecompress(Uint8Array.from([0x04, 0x0d, 0x01])), /Bad copy|Truncated/);
});

test("attestation claims: GitHub and npm SLSA provenance; match against the release", () => {
  const gh = readClaims(unwrapBundle(JSON.parse(Buffer.from(snappyDecompress(fx("github-provenance.json.sn"))).toString("utf8"))));
  assert.equal(gh.kind, "provenance");
  assert.equal(gh.predicateType, "https://slsa.dev/provenance/v1");
  assert.equal(gh.sourceRepository, "https://github.com/cli/cli");
  assert.match(gh.sourceCommit!, /^[0-9a-f]{40}$/);
  assert.ok(gh.subjects.length > 10 && gh.subjects.every((s) => /^[0-9a-f]{64}$/.test(s.digest.sha256)));

  const npm = JSON.parse(fx("npm-sigstore-attestations.json").toString());
  const prov = readClaims(unwrapBundle(npm.attestations[1]));
  assert.equal(prov.sourceCommit, "7d2900eca1c22b3f87c13987c8d4b7c9a29b733a");
  assert.equal(prov.sourceRepository, "https://github.com/sigstore/sigstore-js");
  assert.equal(prov.builderId, "https://github.com/actions/runner/github-hosted");

  const sha = gh.subjects[0].digest.sha256;
  assert.deepEqual(matchClaims(gh, { commitSha: gh.sourceCommit, repositoryUrl: "https://github.com/cli/cli.git", artifactDigests: [{ sha256: sha }] }), { commitMatches: true, repositoryMatches: true, subjectMatches: true });
  assert.deepEqual(matchClaims(gh, { commitSha: "0".repeat(40), repositoryUrl: null, artifactDigests: [{ sha256: "1".repeat(64) }] }), { commitMatches: false, repositoryMatches: null, subjectMatches: false });
  assert.throws(() => unwrapBundle({ hello: 1 }), BundleFormatError);
});

test("OCI references: Docker Hub defaults, registries with ports, digests", () => {
  assert.deepEqual(parseImageRef("alpine"), { registry: "registry-1.docker.io", repository: "library/alpine", tag: "latest", digest: null });
  assert.deepEqual(parseImageRef("ghcr.io/acme/agent:1.4.0"), { registry: "ghcr.io", repository: "acme/agent", tag: "1.4.0", digest: null });
  const d = "sha256:" + "a".repeat(64);
  assert.deepEqual(parseImageRef(`registry.acme.com:5000/team/app@${d}`), { registry: "registry.acme.com:5000", repository: "team/app", tag: null, digest: d });
  assert.equal(parseImageRef("docker.io/bitnami/nginx:1.27")?.registry, "registry-1.docker.io");
  for (const bad of ["", "UPPER/Case", "a b", "ghcr.io/x@sha256:short", "../etc"]) assert.equal(parseImageRef(bad), null, bad);
});

test("CI templates: every platform runs the uploader with the org URL and product", () => {
  const t = ciTemplates({ url: "https://app.relaseal.test/", product: "agent" });
  assert.deepEqual(t.map((x) => x.id), ["github", "gitlab", "bitbucket", "azure", "jenkins"]);
  for (const x of t) {
    assert.match(x.body, /curl -sSfL "\$RELASEAL_URL\/ci\/relaseal\.sh" \| bash/, x.id);
    assert.ok(x.body.includes("https://app.relaseal.test") && !x.body.includes("relaseal.test//"), x.id);
    assert.ok(x.body.includes("agent"), x.id);
    assert.ok(!/rsl_[0-9a-f]{8}_/.test(x.body), "no token in templates");
  }
});
