// Phase 2 integration test: inventory, support, scope, compliance engine, risks,
// technical file, incidents, approvals — against a real PostgreSQL database.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import { eq, sql } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { registerRelease } from "../../src/server/services/sync";
import { importSbom } from "../../src/server/services/sbom";
import { scanRelease } from "../../src/server/services/scan";
import { attachDocument, recordDecision } from "../../src/server/services/governance";
import { updateProductProfile, setSupportPolicy, recordScopeAssessment, scopeDigest } from "../../src/server/services/inventory";
import { requirementView, updateMapping, linkEvidence, unlinkEvidence, productFacts, mappingHistory } from "../../src/server/services/compliance";
import { saveRisk, riskRegister, setRiskStatus } from "../../src/server/services/risks";
import { decide } from "../../src/server/services/approvals";
import { saveTechnicalFileVersion, technicalFile } from "../../src/server/services/techfile";
import { createIncident, loadIncident, prefill, saveReport, addIncidentEvent } from "../../src/server/services/incidents";
import type { Actor } from "../../src/server/services/core";
import type { VulnerabilityProvider } from "../../src/server/providers/types";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;

async function rejectsWith(p: Promise<unknown>, re: RegExp) {
  await assert.rejects(p, (e: unknown) => {
    let msg = "";
    for (let x = e as { message?: string; cause?: unknown } | undefined; x; x = x.cause as typeof x) msg += ` ${x.message ?? ""}`;
    assert.match(msg, re);
    return true;
  });
}

const osv: VulnerabilityProvider = {
  id: "osv",
  query: async (qs) =>
    qs.map((q) =>
      q.name === "openssl-sys" && q.version === "0.9.80"
        ? [{ id: "GHSA-test-0001", aliases: ["CVE-2026-0001"], summary: "Memory corruption", severity: "CRITICAL" as const, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [], fixedVersions: ["0.9.90"] }]
        : [],
    ),
};

let A: Actor, sec: Actor, eng: Actor, productId: string, releaseId: string;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "p2@example.com", emailNormalized: "p2@example.com", name: "Pat", passwordHash: "x" }).returning();
  const org = await createOrganization(u.id, "Phase Two GmbH");
  A = { orgId: org.id, userId: u.id, role: "OWNER", kind: "user" };
  sec = { ...A, role: "SECURITY" };
  eng = { ...A, role: "ENGINEER" };
  const p = await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Edge Gateway", productType: "connected_device" }));
  productId = p.id;
  const rel = await registerRelease(A, { productId, version: "v2.4.0", commitSha: "a".repeat(40) });
  releaseId = rel.id;
  await importSbom(A, releaseId, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "openssl-sys", version: "0.9.80", purl: "pkg:cargo/openssl-sys@0.9.80" }] }), { source: "upload", sourceRef: "gw.cdx.json" });
  await scanRelease(A, releaseId, osv);
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("compliance map: catalogue seeded, controls evaluated from the evidence graph", async () => {
  const view = await withOrg(A.orgId, (tx) => requirementView(tx, productId));
  assert.ok(view.rows.length >= 60);
  const sbom = view.rows.find((r) => r.id === "CRA-AI-P2-1")!;
  assert.equal(sbom.controls.find((c) => c.controlId === "CTL-SBOM")?.state, "satisfied");
  assert.equal(view.rows.find((r) => r.id === "CRA-ART13-SPOC")!.controls[0].state, "missing");
  assert.equal(view.summary.NOT_ASSESSED, view.rows.length);

  await withOrg(A.orgId, (tx) => updateProductProfile(tx, A, productId, { intendedPurpose: "Industrial gateway connecting PLCs to the cloud.", securityContact: "security@example.com", cvdPolicyUrl: "https://example.com/security" }));
  await rejectsWith(withOrg(A.orgId, (tx) => updateProductProfile(tx, A, productId, { cvdPolicyUrl: "javascript:alert(1)" })), /http/);
  const after = await withOrg(A.orgId, (tx) => requirementView(tx, productId));
  assert.equal(after.rows.find((r) => r.id === "CRA-ART13-SPOC")!.controls[0].state, "satisfied");
  assert.equal(after.rows.find((r) => r.id === "CRA-AI-P2-5")!.suggested !== "NOT_ASSESSED", true);
});

test("requirement workflow: statuses, N/A justification, history, evidence links", async () => {
  await rejectsWith(withOrg(A.orgId, (tx) => updateMapping(tx, A, productId, "CRA-AI-P1-2M", { status: "NOT_APPLICABLE_WITH_REASON", notApplicableReason: "n/a" })), /at least 10/);
  await withOrg(A.orgId, (tx) => updateMapping(tx, A, productId, "CRA-AI-P1-2M", { status: "NOT_APPLICABLE_WITH_REASON", notApplicableReason: "Gateway stores no user data; configuration reset covered by Part I(2)(b)." }));
  await withOrg(A.orgId, (tx) => updateMapping(tx, A, productId, "CRA-AI-P1-2M", { status: "REVIEW_REQUIRED", notes: "Re-check after v3 storage feature" }));
  const hist = await withOrg(A.orgId, (tx) => mappingHistory(tx, productId, "CRA-AI-P1-2M"));
  assert.equal(hist.length, 2);
  await rejectsWith(withOrg(A.orgId, (tx) => updateMapping(tx, A, productId, "CRA-NOPE", { status: "IN_PROGRESS" })), /not found/);

  const doc = await withOrg(A.orgId, (tx) => attachDocument(tx, A, null, { title: "Threat model v1", kind: "design", content: "STRIDE analysis", productId }));
  await withOrg(A.orgId, (tx) => linkEvidence(tx, A, productId, "CRA-AI-P1-2D", doc.id));
  let view = await withOrg(A.orgId, (tx) => requirementView(tx, productId));
  const r = view.rows.find((x) => x.id === "CRA-AI-P1-2D")!;
  assert.equal(r.linked.length, 1);
  assert.equal(r.suggested, "EVIDENCE_AVAILABLE");
  await withOrg(A.orgId, (tx) => unlinkEvidence(tx, A, productId, "CRA-AI-P1-2D", doc.id));
  view = await withOrg(A.orgId, (tx) => requirementView(tx, productId));
  assert.equal(view.rows.find((x) => x.id === "CRA-AI-P1-2D")!.linked.length, 0);
  // Release evidence links stay permanent.
  await rejectsWith(withOrg(A.orgId, (tx) => tx.delete(schema.evidenceLinks).where(eq(schema.evidenceLinks.entityType, "release"))), /permanent/);
});

test("support lifecycle and scope assessment", async () => {
  await rejectsWith(withOrg(A.orgId, (tx) => setSupportPolicy(tx, A, productId, { supportStart: "2026-01-01", supportEnd: "2025-01-01", updatePolicy: "Monthly security patches" })), /after support start/);
  await withOrg(A.orgId, (tx) => setSupportPolicy(tx, A, productId, { supportStart: "2026-01-01", supportEnd: "2031-12-31", updatePolicy: "Security fixes within 30 days for supported releases", rationale: "Industrial customers operate gateways for 5+ years; matches component vendor LTS.", endDatePublished: true, releaseRule: "latest_minor_per_major" }));
  const facts = await withOrg(A.orgId, (tx) => productFacts(tx, productId));
  assert.deepEqual(facts.supportTable.filter((s) => s.supported).map((s) => s.version), ["v2.4.0"]);
  const s = await withOrg(A.orgId, (tx) => recordScopeAssessment(tx, A, productId, { digital: "yes", market: "yes", commercial: "yes", saas_only: "no", sector_excluded: "no", defence: "no", placed_before_2027: "yes" }, ["I-12"]));
  assert.equal(s.outcome, "MANUAL_REVIEW_REQUIRED");
  await withOrg(A.orgId, (tx) => decide(tx, sec, "scope_assessment", s.id, { decision: "approved", expectedDigest: scopeDigest(s) }));
  const view = await withOrg(A.orgId, (tx) => requirementView(tx, productId));
  assert.equal(view.rows.find((r) => r.id === "CRA-ART13-SP")!.controls.find((c) => c.controlId === "CTL-SUPPORT-PERIOD")!.state, "satisfied");
});

test("risk register: revisions are immutable, approval binds to the current revision", async () => {
  await rejectsWith(withOrg(A.orgId, (tx) => saveRisk(tx, eng, productId, null, { title: "Bad scale", asset: "a", threat: "t", impact: 9, likelihood: 1, residualImpact: 1, residualLikelihood: 1 })), /1 to 5/);
  const risk = await withOrg(A.orgId, (tx) =>
    saveRisk(tx, eng, productId, null, { title: "Firmware update tampering", asset: "Update channel", threat: "MITM on update download", scenario: "Attacker serves modified image", impact: 5, likelihood: 3, mitigation: "Signed images verified in bootloader", treatment: "mitigate", residualImpact: 5, residualLikelihood: 1, requirements: ["CRA-AI-P1-2F", "evil"] }),
  );
  let reg = await withOrg(A.orgId, (tx) => riskRegister(tx, productId));
  assert.equal(reg[0].inherent, 15);
  assert.deepEqual(reg[0].content.requirements, ["CRA-AI-P1-2F"]);
  await rejectsWith(withOrg(A.orgId, (tx) => decide(tx, eng, "risk_revision", reg[0].current.id, { decision: "approved", expectedDigest: reg[0].current.digest })), /cannot approve/);
  await withOrg(A.orgId, (tx) => setRiskStatus(tx, eng, risk.id, "in_review"));
  await withOrg(A.orgId, (tx) => decide(tx, sec, "risk_revision", reg[0].current.id, { decision: "approved", expectedDigest: reg[0].current.digest }));
  reg = await withOrg(A.orgId, (tx) => riskRegister(tx, productId));
  assert.equal(reg[0].status, "approved");
  // A new revision returns the risk to draft; the old approval does not carry over.
  await withOrg(A.orgId, (tx) => saveRisk(tx, eng, productId, risk.id, { ...reg[0].content, residualLikelihood: 2 }));
  reg = await withOrg(A.orgId, (tx) => riskRegister(tx, productId));
  assert.equal(reg[0].status, "draft");
  assert.equal(reg[0].history.length, 2);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.riskRevisions).set({ digest: "x" })), /append-only|permission denied/);
});

test("technical file: generated from data with citations, versioned, approval bound to digest", async () => {
  const v1 = await withOrg(A.orgId, (tx) => saveTechnicalFileVersion(tx, A, productId, { standards: "IEC 62443-4-1 practices applied (partial)." }, "Initial draft"));
  const tf = await withOrg(A.orgId, (tx) => technicalFile(tx, productId));
  const sections = tf.current!.sections as { key: string; generated: { text: string; citations: unknown[] }[]; human: string; gaps: string[] }[];
  const design = sections.find((s) => s.key === "design")!;
  assert.ok(design.generated.some((p) => /SBOM/.test(p.text) && p.citations.length > 0));
  assert.ok(sections.every((s) => s.generated.every((p) => p.citations.length > 0)), "every generated paragraph cites a source");
  assert.equal(sections.find((s) => s.key === "standards")!.human, "IEC 62443-4-1 practices applied (partial).");
  assert.equal(tf.approved, false);
  await withOrg(A.orgId, (tx) => decide(tx, sec, "technical_document_version", v1.id, { decision: "approved", expectedDigest: v1.digest }));
  assert.equal((await withOrg(A.orgId, (tx) => technicalFile(tx, productId))).approved, true);
  await withOrg(A.orgId, (tx) => saveTechnicalFileVersion(tx, A, productId, {}, "Second"));
  assert.equal((await withOrg(A.orgId, (tx) => technicalFile(tx, productId))).approved, false, "new version needs new approval");
});

test("incident case: affected releases from the graph, deadlines, prefilled reports, submission tracking", async () => {
  await rejectsWith(withOrg(A.orgId, (tx) => createIncident(tx, A, { kind: "actively_exploited_vulnerability", title: "Future", awareAt: new Date(Date.now() + 86_400_000).toISOString() })), /future/);
  const aware = new Date(Date.now() - 3_600_000);
  const inc = await withOrg(A.orgId, (tx) => createIncident(tx, A, { kind: "actively_exploited_vulnerability", title: "openssl-sys exploited in the wild", awareAt: aware.toISOString(), vulnerabilityId: "CVE-2026-0001", summary: "Exploitation reported by CERT." }));
  assert.match(inc.reference, /^INC-\d{4}-001$/);
  const [occ] = await withOrg(A.orgId, (tx) => tx.select().from(schema.vulnerabilityOccurrences));
  await withOrg(A.orgId, (tx) => recordDecision(tx, sec, occ.id, { status: "AFFECTED", statement: "Reachable via TLS handshake; patch scheduled in 2.4.1" }));
  let view = await withOrg(A.orgId, (tx) => loadIncident(tx, inc.id));
  assert.equal(view.affected.length, 1);
  assert.equal(view.findings[0].component, "openssl-sys");
  assert.equal(view.deadlines[0].due?.getTime(), aware.getTime() + 24 * 3_600_000);
  assert.equal(view.deadlines[2].due, null);
  const draft = prefill(view, "notification");
  assert.match(draft.product, /Edge Gateway v2\.4\.0/);
  assert.match(draft.user_measures, /0\.9\.90/);
  assert.match(draft.measures_taken, /patch scheduled/);
  const rep = await withOrg(A.orgId, (tx) => saveReport(tx, A, inc.id, "notification", draft));
  await rejectsWith(withOrg(A.orgId, (tx) => saveReport(tx, A, inc.id, "bogus", {})), /does not apply/);
  await withOrg(A.orgId, (tx) => decide(tx, sec, "incident_report", rep.id, { decision: "approved", expectedDigest: rep.digest }));
  await withOrg(A.orgId, (tx) => addIncidentEvent(tx, A, inc.id, { kind: "submitted_notification", body: "Submitted in SRP, ref 123" }));
  await withOrg(A.orgId, (tx) => addIncidentEvent(tx, A, inc.id, { kind: "corrective_measure_available", body: "2.4.1 released" }));
  view = await withOrg(A.orgId, (tx) => loadIncident(tx, inc.id));
  assert.equal(view.incident.status, "reporting");
  assert.ok(view.deadlines[2].due, "final report deadline starts once a corrective measure exists");
  const [{ broken }] = await withOrg(A.orgId, (tx) => tx.execute<{ broken: number | null }>(sql`select relaseal.verify_audit_chain(${A.orgId}::uuid) as broken`));
  assert.equal(broken, null);
});
