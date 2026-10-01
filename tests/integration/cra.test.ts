// CRA outputs against a real database: SRP submission records, CVD intake → case,
// CSAF advisories from decisions, EU declaration revisions and approvals.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import { and, eq } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { registerRelease } from "../../src/server/services/sync";
import { importSbom } from "../../src/server/services/sbom";
import { scanRelease } from "../../src/server/services/scan";
import { recordDecision } from "../../src/server/services/governance";
import { createIncident, loadIncident, recordSubmission, saveReport } from "../../src/server/services/incidents";
import { getPolicy, openCaseFromReport, publicOrganization, savePolicy, submitVulnerabilityReport } from "../../src/server/services/disclosure";
import { buildAdvisoryDocument, createAdvisory, publicAdvisories, publishAdvisory } from "../../src/server/services/advisories";
import { declarationView, saveDeclaration } from "../../src/server/services/declarations";
import { decide } from "../../src/server/services/approvals";
import { validateCsaf } from "../../src/server/compliance/csaf";
import type { Actor } from "../../src/server/services/core";
import type { VulnerabilityProvider } from "../../src/server/providers/types";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";
process.env.NEXT_PUBLIC_SITE_URL = "https://relaseal.test";

const osv: VulnerabilityProvider = {
  id: "osv",
  query: async (qs) =>
    qs.map((q) =>
      q.name === "log4j-core" && q.version === "2.14.1"
        ? [{ id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"], summary: "Log4Shell remote code execution", severity: "CRITICAL" as const, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"], fixedVersions: ["2.15.0"] }]
        : [],
    ),
};

let A: Actor, S: Actor, B: Actor, productId: string, oldRel: string, newRel: string;
const sbom = (v: string) => JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "log4j-core", version: v, purl: `pkg:maven/org.apache.logging.log4j/log4j-core@${v}` }] });

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "cra@example.com", emailNormalized: "cra@example.com", name: "Ana", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "sec@example.com", emailNormalized: "sec@example.com", name: "Sec", passwordHash: "x" }).returning();
  const [u3] = await systemDb().insert(schema.users).values({ email: "b@example.com", emailNormalized: "b@example.com", name: "Bo", passwordHash: "x" }).returning();
  const org = await createOrganization(u.id, "Northstar Devices");
  A = { orgId: org.id, userId: u.id, role: "OWNER", kind: "user" };
  await systemDb().insert(schema.memberships).values({ organizationId: org.id, userId: u2.id, role: "SECURITY" });
  S = { orgId: org.id, userId: u2.id, role: "SECURITY", kind: "user" };
  B = { orgId: (await createOrganization(u3.id, "Other")).id, userId: u3.id, role: "OWNER", kind: "user" };
  const p = await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Northstar Agent" }));
  productId = p.id;
  await withOrg(A.orgId, (tx) => tx.update(schema.products).set({ manufacturerName: "Northstar Devices S.L.", manufacturerAddress: "Calle Mayor 1, Madrid" }).where(eq(schema.products.id, productId)));
  oldRel = (await registerRelease(A, { productId, version: "3.8.11", commitSha: "a".repeat(40) })).id;
  newRel = (await registerRelease(A, { productId, version: "3.8.12", commitSha: "b".repeat(40) })).id;
  await importSbom(A, oldRel, sbom("2.14.1"), { source: "upload", sourceRef: "old.cdx.json" });
  await importSbom(A, newRel, sbom("2.17.1"), { source: "upload", sourceRef: "new.cdx.json" });
  await scanRelease(A, oldRel, osv);
  await scanRelease(A, newRel, osv);
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("SRP: submissions follow the stage order, bind the draft digest and set the SRP notification id", async () => {
  const inc = await withOrg(A.orgId, (tx) => createIncident(tx, A, { kind: "actively_exploited_vulnerability", title: "Log4Shell exploited in agent", awareAt: new Date(Date.now() - 3600_000).toISOString(), vulnerabilityId: "CVE-2021-44228" }));
  await assert.rejects(withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "early_warning", externalReference: "SRP-1" })), /Save the draft/);
  const draft = await withOrg(A.orgId, (tx) => saveReport(tx, A, inc.id, "early_warning", { title: "Log4Shell exploited", summary: "RCE via JNDI lookups is exploited in the wild." }));
  await withOrg(A.orgId, (tx) => saveReport(tx, A, inc.id, "notification", { nature: "JNDI", measures_taken: "Patched", user_measures: "Update" }));
  await assert.rejects(withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "notification", externalReference: "SRP-1" })), /early warning first/);
  await assert.rejects(withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "early_warning" })), /Notification ID/);
  await assert.rejects(withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "early_warning", externalReference: "SRP-1", submittedAt: new Date(Date.now() + 3600_000).toISOString() })), /future/);
  const ew = await withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "early_warning", externalReference: "SRP-2026-000123" }));
  assert.equal(ew.reportDigest, draft.digest);
  await assert.rejects(withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "notification", externalReference: "SRP-OTHER" })), /linked to SRP notification SRP-2026-000123/);
  const n = await withOrg(A.orgId, (tx) => recordSubmission(tx, A, inc.id, { stage: "notification", pecReasons: "Disclosure would endanger an ongoing coordinated fix." }));
  assert.equal(n.externalReference, "SRP-2026-000123", "follow-ups reuse the notification id");
  assert.equal(n.pecInvoked, true);
  const view = await withOrg(A.orgId, (tx) => loadIncident(tx, inc.id));
  assert.equal(view.incident.srpNotificationId, "SRP-2026-000123");
  assert.ok(view.incident.notificationSubmittedAt, "72h submission recorded on the case");
  assert.equal(view.incident.status, "reporting");
  assert.equal(view.manufacturer.name, "Northstar Devices S.L.");
  assert.deepEqual(view.submissions.map((s) => s.stage), ["early_warning", "notification"]);
  assert.ok(view.events.some((e) => e.kind === "submitted_early_warning"), "reminders keep seeing the submission");
  await assert.rejects(systemDb().update(schema.incidentSubmissions).set({ externalReference: "x" }).where(eq(schema.incidentSubmissions.id, ew.id)), (e: unknown) => /not permitted \(append-only/.test(String((e as { cause?: unknown }).cause ?? e)));
});

test("CVD: published policy, public report with rate-limit-free service path, case opened from it", async () => {
  assert.equal(await publicOrganization("northstar-devices"), null, "nothing public before publishing");
  await assert.rejects(withOrg(A.orgId, (tx) => savePolicy(tx, A, { published: true, intakeEnabled: false })), /contact channel/);
  await withOrg(A.orgId, (tx) => savePolicy(tx, A, { published: true, contactEmail: "security@northstar.example", websiteUrl: "https://northstar.example" }));
  const pub = await publicOrganization("northstar-devices");
  assert.equal(pub?.name, "Northstar Devices");
  assert.deepEqual(pub?.products.map((p) => p.name), ["Northstar Agent"]);
  assert.equal((await withOrg(A.orgId, (tx) => getPolicy(tx))).acknowledgeDays, 5);

  await assert.rejects(submitVulnerabilityReport(A.orgId, { reporterEmail: "not-an-email", title: "x", description: "y" }, "1.2.3.4"), /valid email/);
  const id = await submitVulnerabilityReport(A.orgId, { productId, reporterEmail: "res@example.org", reporterName: "Res", title: "Path traversal in updater", description: "GET /update?file=../../etc/passwd returns the file." }, "1.2.3.4");
  const [r] = await withOrg(A.orgId, (tx) => tx.select().from(schema.vulnerabilityReports).where(eq(schema.vulnerabilityReports.id, id)));
  assert.equal(r.status, "new");
  assert.ok(r.sourceIpHash && !r.sourceIpHash.includes("1.2.3.4"), "IP stored only as a keyed hash");
  assert.equal((await withOrg(B.orgId, (tx) => tx.select().from(schema.vulnerabilityReports))).length, 0, "tenant isolated");
  const events = await systemDb().select().from(schema.outboundEvents).where(and(eq(schema.outboundEvents.organizationId, A.orgId), eq(schema.outboundEvents.type, "vulnerability.reported")));
  assert.equal(events.length, 1);

  const inc = await withOrg(A.orgId, (tx) => openCaseFromReport(tx, S, id, "vulnerability_case"));
  assert.equal(inc.kind, "vulnerability_case");
  assert.equal(inc.awareAt.toISOString(), r.receivedAt.toISOString(), "awareness = when the report arrived");
  await assert.rejects(withOrg(A.orgId, (tx) => openCaseFromReport(tx, S, id, "vulnerability_case")), /already open/);
});

test("CSAF advisory from decisions: affected / fixed, valid, immutable revisions, public listing", async () => {
  const occ = await withOrg(A.orgId, (tx) => tx.select().from(schema.vulnerabilityOccurrences).where(eq(schema.vulnerabilityOccurrences.releaseId, oldRel)));
  assert.equal(occ.length, 1);
  await withOrg(A.orgId, (tx) => recordDecision(tx, S, occ[0].id, { status: "AFFECTED", statement: "Upgrade to 3.8.12, or set log4j2.formatMsgNoLookups=true." }));

  const a = await withOrg(A.orgId, (tx) => createAdvisory(tx, A, { title: "Log4Shell in Northstar Agent", vulnerabilityIds: ["CVE-2021-44228"], releaseIds: [oldRel, newRel], summary: "3.8.11 is affected." }));
  assert.equal(a.trackingId, `NORTHSTAR-DEVICES-SA-${new Date().getUTCFullYear()}-001`);
  const preview = await withOrg(A.orgId, (tx) => buildAdvisoryDocument(tx, a.id, { version: 1, status: "final", changeSummary: "Initial" }));
  assert.deepEqual(preview.errors, []);
  const v = (preview.doc as { vulnerabilities: { product_status: Record<string, string[]>; remediations: { category: string; details: string }[] }[] }).vulnerabilities[0];
  assert.deepEqual(Object.keys(v.product_status).sort(), ["known_affected", "known_not_affected"], "3.8.12 has no finding → not affected (component not present at a vulnerable version)");
  assert.match(v.remediations[0].details, /formatMsgNoLookups/);

  const p1 = await withOrg(A.orgId, (tx) => publishAdvisory(tx, S, a.id, { status: "final", changeSummary: "Initial version." }));
  const p2 = await withOrg(A.orgId, (tx) => publishAdvisory(tx, S, a.id, { status: "final", changeSummary: "Clarified mitigation." }));
  assert.deepEqual([p1.version, p2.version], [1, 2]);
  await assert.rejects(withOrg(A.orgId, (tx) => publishAdvisory(tx, S, a.id, { status: "interim", changeSummary: "" })), /cannot go back to interim/);
  const list = await publicAdvisories(A.orgId);
  assert.equal(list.length, 1);
  assert.equal(list[0].version, 2);
  const doc = list[0].document as { document: { tracking: { revision_history: unknown[]; version: string } } };
  assert.equal(doc.document.tracking.revision_history.length, 2);
  assert.deepEqual(validateCsaf(list[0].document), []);
  assert.equal((await publicAdvisories(B.orgId)).length, 0);
  const [rev] = await systemDb().select().from(schema.advisoryRevisions).where(eq(schema.advisoryRevisions.advisoryId, a.id)).limit(1);
  await assert.rejects(systemDb().update(schema.advisoryRevisions).set({ changeSummary: "tamper" }).where(eq(schema.advisoryRevisions.id, rev.id)), (e: unknown) => /not permitted \(append-only/.test(String((e as { cause?: unknown }).cause ?? e)));

  const amber = await withOrg(A.orgId, (tx) => createAdvisory(tx, A, { title: "Internal", vulnerabilityIds: ["CVE-2021-44228"], releaseIds: [oldRel], tlp: "AMBER" }));
  await withOrg(A.orgId, (tx) => publishAdvisory(tx, S, amber.id, { status: "final", changeSummary: "x" }));
  assert.equal((await publicAdvisories(A.orgId)).length, 1, "only TLP:WHITE is public");
});

test("EU declaration: prefilled from the product, revisions, separation of duties on approval", async () => {
  const v0 = await withOrg(A.orgId, (tx) => declarationView(tx, productId));
  assert.equal(v0.prefill.manufacturer_name, "Northstar Devices S.L.");
  assert.equal(v0.prefill.procedure, "module_a");
  const d = await withOrg(A.orgId, (tx) => saveDeclaration(tx, A, productId, { ...v0.prefill, place: "Madrid", signatory_name: "Ana", signatory_function: "CEO", product_identification: "3.8.x" }));
  assert.equal(d.revision, 1);
  await assert.rejects(withOrg(A.orgId, (tx) => decide(tx, A, "conformity_declaration", d.id, { decision: "approved", expectedDigest: d.digest })), /Another approver/);
  await withOrg(A.orgId, (tx) => decide(tx, S, "conformity_declaration", d.id, { decision: "approved", expectedDigest: d.digest }));
  const v1 = await withOrg(A.orgId, (tx) => declarationView(tx, productId));
  assert.equal(v1.approved, true);
  const d2 = await withOrg(A.orgId, (tx) => saveDeclaration(tx, A, productId, { ...(v1.current!.content as Record<string, string>), standards: "EN 18031-1" }));
  const v2 = await withOrg(A.orgId, (tx) => declarationView(tx, productId));
  assert.equal(v2.current!.id, d2.id);
  assert.equal(v2.approved, false, "a new revision needs a new approval");
});
