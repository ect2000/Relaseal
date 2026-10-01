// Scanner imports, CI artifacts and Sigstore attestations against a real database.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import postgres from "postgres";
import { eq } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct, updateRequiredEvidence } from "../../src/server/services/products";
import { registerRelease } from "../../src/server/services/sync";
import { importSbom } from "../../src/server/services/sbom";
import { scanRelease } from "../../src/server/services/scan";
import { importScannerReport } from "../../src/server/services/scanner-import";
import { recordAttestation, registerArtifacts } from "../../src/server/services/supply-chain";
import { loadPassport } from "../../src/server/services/passport";
import { snappyDecompress } from "../../src/server/supplychain/snappy";
import type { Actor } from "../../src/server/services/core";
import type { VulnerabilityProvider } from "../../src/server/providers/types";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";

const fx = (p: string) => readFileSync(new URL(`../fixtures/${p}`, import.meta.url));
const ghBundle = JSON.parse(Buffer.from(snappyDecompress(fx("github-provenance.json.sn"))).toString("utf8"));
const statement = JSON.parse(Buffer.from(ghBundle.dsseEnvelope.payload, "base64").toString("utf8"));
const COMMIT: string = statement.predicate.buildDefinition.resolvedDependencies.find((d: { digest?: { gitCommit?: string } }) => d.digest?.gitCommit).digest.gitCommit;
const SUBJECT: { name: string; digest: { sha256: string } } = statement.subject[0];
const verified = async () => ({ verified: true, error: null, identity: "https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk", issuer: "https://token.actions.githubusercontent.com" });
const rejected = async () => ({ verified: false, error: "VerificationError: DSSE payload hash mismatch", identity: null, issuer: null });

const osv: VulnerabilityProvider = {
  id: "osv",
  query: async (qs) => qs.map((q) => (q.name === "log4j-core" ? [{ id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"], summary: "Log4Shell", severity: "CRITICAL" as const, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [], fixedVersions: ["2.15.0"] }] : [])),
};

let A: Actor, productId: string, releaseId: string;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "sc@example.com", emailNormalized: "sc@example.com", name: "Ana", passwordHash: "x" }).returning();
  A = { orgId: (await createOrganization(u.id, "Supply Co")).id, userId: u.id, role: "OWNER", kind: "user" };
  productId = (await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "gh" }))).id;
  releaseId = (await registerRelease(A, { productId, version: "v2.102.0", commitSha: COMMIT })).id;
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("scanner import needs an SBOM, matches components, and merges with OSV ids", async () => {
  await assert.rejects(importScannerReport(A, releaseId, fx("scanners/trivy.json").toString()), /Upload the release SBOM first/);
  await importSbom(A, releaseId, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "log4j-core", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }] }), { source: "upload", sourceRef: "sbom.json" });
  await scanRelease(A, releaseId, osv);
  const r = await importScannerReport(A, releaseId, fx("scanners/trivy.json").toString());
  assert.equal(r.tool, "trivy");
  assert.equal(r.reported, 2);
  assert.equal(r.matched, 1);
  assert.equal(r.unmatched, 1);
  assert.match(r.unmatchedSample[0], /CVE-2099-0001 in not-in-sbom@1\.0\.0/);
  assert.equal(r.introduced, 0, "Trivy's CVE is the same finding as OSV's GHSA (alias), not a duplicate");
  const occ = await withOrg(A.orgId, (tx) => tx.select().from(schema.vulnerabilityOccurrences).where(eq(schema.vulnerabilityOccurrences.releaseId, releaseId)));
  assert.equal(occ.length, 1);
  assert.equal(occ[0].vulnerabilityId, "GHSA-jfh8-c2jp-5v3q");
  for (const f of ["grype.json", "snyk.json", "dependency-track.json"]) {
    const x = await importScannerReport(A, releaseId, fx(`scanners/${f}`).toString());
    assert.equal(x.matched, 1, f);
    assert.equal(x.introduced, 0, `${f} merges with the existing finding`);
  }
  const scans = await withOrg(A.orgId, (tx) => tx.select({ provider: schema.vulnerabilityScans.provider }).from(schema.vulnerabilityScans).where(eq(schema.vulnerabilityScans.releaseId, releaseId)));
  assert.deepEqual(scans.map((s) => s.provider).sort(), ["dependency-track", "grype", "osv", "snyk", "trivy"]);
  await assert.rejects(importScannerReport(A, releaseId, "{}"), /Unrecognized report/);
});

test("CI artifacts with digests; attestations verified, matched to commit and artifact, idempotent", async () => {
  await assert.rejects(registerArtifacts(A, releaseId, [{ name: "x", sha256: "nothex" }]), /lowercase hex/);
  const arts = await registerArtifacts(A, releaseId, [{ name: SUBJECT.name, sha256: SUBJECT.digest.sha256, sizeBytes: 100 }, { name: "ghcr.io/cli/cli:2.102.0", kind: "oci_image", sha256: "b".repeat(64) }]);
  assert.equal(arts.length, 2);

  const a1 = await recordAttestation(A, releaseId, { bundle: ghBundle }, "api", verified);
  assert.equal(a1.kind, "provenance");
  assert.equal(a1.verified, true);
  assert.equal(a1.commitMatches, true, "provenance built from the release commit");
  assert.equal(a1.subjectMatches, true, "covers a registered artifact");
  assert.equal(a1.artifactId, arts[0].id);
  assert.equal((await recordAttestation(A, releaseId, ghBundle, "api", verified)).duplicate, true);

  const tampered = JSON.parse(JSON.stringify(ghBundle));
  tampered.dsseEnvelope.signatures[0].sig = "AAAA";
  const a2 = await recordAttestation(A, releaseId, tampered, "upload", rejected);
  assert.equal(a2.verified, false);
  assert.match(a2.verificationError!, /mismatch/);
  await assert.rejects(recordAttestation(A, releaseId, { not: "a bundle" }, "api", verified), /Not a Sigstore bundle/);

  // Opt-in requirement: only verified attestations count.
  await withOrg(A.orgId, (tx) => updateRequiredEvidence(tx, A, productId, ["provenance"]));
  const p = await withOrg(A.orgId, (tx) => loadPassport(tx, releaseId));
  const item = p.completeness.items.find((i) => i.key === "provenance")!;
  assert.equal(item.state, "complete");
  assert.match(item.detail, /1 verified attestation/);
  assert.ok(p.evidence.some((e) => e.type === "PROVENANCE" && /verified, built from .* \(release commit\)/.test(e.title)));
  const [row] = await systemDb().select().from(schema.artifactAttestations).where(eq(schema.artifactAttestations.id, a1.id));
  await assert.rejects(systemDb().update(schema.artifactAttestations).set({ verified: false }).where(eq(schema.artifactAttestations.id, row.id)), (e: unknown) => /not permitted \(append-only/.test(String((e as { cause?: unknown }).cause ?? e)));
});
