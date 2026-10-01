// Phase 1 integration test against a real PostgreSQL database.
// Run: TEST_DATABASE_URL=postgres://... npm run test:integration
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import { sql, eq } from "drizzle-orm";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");

import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization, inviteMember, pendingInvitationsFor, acceptInvitation, listMembers } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { connectRepository, syncRepository, collectRelease, registerRelease } from "../../src/server/services/sync";
import { importSbom } from "../../src/server/services/sbom";
import { scanRelease } from "../../src/server/services/scan";
import { recordDecision, recordRiskReview, approveRelease, attachDocument } from "../../src/server/services/governance";
import { loadPassport } from "../../src/server/services/passport";
import { releaseDiff, passportExport, cyclonedxVex } from "../../src/server/services/exports";
import { claimJobs, enqueue } from "../../src/server/jobs/queue";
import { audit } from "../../src/server/services/core";
import { contentDigest, canonicalize, sha256Hex } from "../../src/server/domain/canonical";
import type { Actor } from "../../src/server/services/core";
import type { SourceProvider, VulnerabilityProvider } from "../../src/server/providers/types";

const SHA1 = "1".repeat(40),
  SHA2 = "2".repeat(40);

function fakeGitHub(): SourceProvider {
  const rel = (id: string, tag: string, day: number) => ({
    provider: "github" as const,
    externalId: id,
    tagName: tag,
    name: tag,
    publishedAt: new Date(`2026-09-${day}T10:00:00Z`),
    isPrerelease: false,
    isDraft: false,
    htmlUrl: `https://github.com/acme/agent/releases/tag/${tag}`,
    notes: "notes",
    assets: [{ externalId: `${id}0`, name: "agent.tar.gz", contentType: "application/gzip", sizeBytes: 10, downloadUrl: "https://github.com/x", sha256: "a".repeat(64) }],
  });
  return {
    id: "github",
    getRepository: async () => ({ provider: "github", externalId: "99", owner: "acme", name: "agent", fullName: "acme/agent", defaultBranch: "main", htmlUrl: "https://github.com/acme/agent", isPrivate: false }),
    listReleases: async () => [rel("2", "v1.1.0", 21), rel("1", "v1.0.0", 14)],
    getReleaseByTag: async (_r, tag) => (tag === "v1.1.0" ? rel("2", "v1.1.0", 21) : rel("1", "v1.0.0", 14)),
    getCommit: async (_r, ref) => ({ sha: ref === "v1.1.0" ? SHA2 : SHA1, message: "release", authorName: "dev", authoredAt: new Date("2026-09-01"), htmlUrl: null }),
    compare: async () => ({ totalCommits: 0, commits: [], htmlUrl: null }),
    listRunsForCommit: async (_r, sha) => [{ externalId: `run-${sha[0]}`, name: "build", runNumber: 10, event: "push", status: "completed", conclusion: "success", headSha: sha, htmlUrl: null, startedAt: new Date(), completedAt: new Date() }],
    listChecksForCommit: async (_r, sha) => [{ externalId: `chk-${sha[0]}`, name: "CodeQL", appName: "GitHub Code Scanning", status: "completed", conclusion: "success", htmlUrl: null, completedAt: new Date() }],
    downloadAsset: async () => new Uint8Array(),
  };
}

const fakeOsv: VulnerabilityProvider = {
  id: "osv",
  query: async (qs) =>
    qs.map((q) =>
      q.name === "lodash" && q.version === "4.17.20"
        ? [{ id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"], summary: "Command injection", severity: "HIGH" as const, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [], fixedVersions: ["4.17.21"] }]
        : [],
    ),
};

const sbom = (lodash: string, extra: object[] = []) =>
  JSON.stringify({
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    components: [
      { name: "lodash", version: lodash, purl: `pkg:npm/lodash@${lodash}`, licenses: [{ license: { id: "MIT" } }] },
      { name: "react", version: "19.0.0", purl: "pkg:npm/react@19.0.0" },
      ...extra,
    ],
  });

process.env.DATABASE_URL = url;

/** Drizzle wraps driver errors; match against the message chain. */
async function rejectsWith(p: Promise<unknown>, re: RegExp) {
  await assert.rejects(p, (e: unknown) => {
    let msg = "";
    for (let x = e as { message?: string; cause?: unknown } | undefined; x; x = x.cause as typeof x) msg += ` ${x.message ?? ""}`;
    assert.match(msg, re);
    return true;
  });
}

let A: Actor, B: Actor, secA: Actor, productId: string;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const db = systemDb();
  const [u1] = await db.insert(schema.users).values({ email: "a@example.com", emailNormalized: "a@example.com", name: "Alice", passwordHash: "x" }).returning();
  const [u2] = await db.insert(schema.users).values({ email: "b@example.com", emailNormalized: "b@example.com", name: "Bob", passwordHash: "x" }).returning();
  const orgA = await createOrganization(u1.id, "Acme Devices");
  const orgB = await createOrganization(u2.id, "Other Corp");
  A = { orgId: orgA.id, userId: u1.id, role: "OWNER", kind: "user" };
  secA = { ...A, role: "SECURITY" };
  B = { orgId: orgB.id, userId: u2.id, role: "OWNER", kind: "user" };
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("schema mirror matches database columns", async () => {
  const cols = await systemDb().execute<{ table_name: string; column_name: string }>(
    sql`select table_name, column_name from information_schema.columns where table_schema = 'relaseal'`,
  );
  const have = new Set(cols.map((c) => `${c.table_name}.${c.column_name}`));
  for (const t of Object.values(schema)) {
    if (!t || typeof t !== "object" || !(Symbol.for("drizzle:IsDrizzleTable") in (t as object))) continue;
    const table = t as Table;
    for (const c of Object.values(getTableColumns(table))) assert.ok(have.has(`${getTableName(table)}.${c.name}`), `${getTableName(table)}.${c.name} missing in DB`);
  }
});

test("Phase 1 vertical slice: repository → releases → evidence → SBOM → scan → decisions → approval", async () => {
  const product = await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Northstar Agent", productType: "desktop" }));
  productId = product.id;
  assert.equal(product.slug, "northstar-agent");

  const repo = await connectRepository(A, productId, "https://github.com/acme/agent", null, fakeGitHub);
  const sync = await syncRepository(A, repo.id, fakeGitHub);
  assert.deepEqual(sync, { seen: 2, discovered: 2 });
  const again = await syncRepository(A, repo.id, fakeGitHub);
  assert.equal(again.discovered, 0, "sync is idempotent");

  const jobs = await claimJobs(systemDb(), 10);
  assert.deepEqual(jobs.map((j) => j.kind).sort(), ["release.collect", "release.collect", "repository.sync"]);

  const rels = await withOrg(A.orgId, (tx) => tx.select().from(schema.releases).orderBy(schema.releases.version));
  const [v100, v110] = rels;
  for (const r of rels) await collectRelease(A, r.id, fakeGitHub);
  await collectRelease(A, v110.id, fakeGitHub); // re-collection must not duplicate evidence

  let p = await withOrg(A.orgId, (tx) => loadPassport(tx, v110.id));
  assert.equal(p.release.commitSha, SHA2);
  const state = Object.fromEntries(p.completeness.items.map((i) => [i.key, i.state]));
  assert.equal(state.source, "complete");
  assert.equal(state.build, "complete");
  assert.equal(state.artifact_hash, "complete");
  assert.equal(state.security_tests, "complete");
  assert.equal(state.sbom, "missing");
  assert.equal(p.evidence.filter((e) => e.type === "CI_RUN").length, 1);

  await importSbom(A, v100.id, sbom("4.17.20"), { source: "upload", sourceRef: "v100.cdx.json" });
  await importSbom(A, v110.id, sbom("4.17.20", [{ name: "zod", version: "4.0.0", purl: "pkg:npm/zod@4.0.0" }]), { source: "upload", sourceRef: "v110.cdx.json" });
  await rejectsWith(importSbom(A, v110.id, sbom("4.17.20", [{ name: "zod", version: "4.0.0", purl: "pkg:npm/zod@4.0.0" }]), { source: "upload", sourceRef: "dup" }), /already attached/);
  await rejectsWith(importSbom(A, v110.id, "{bad", { source: "upload", sourceRef: "bad" }), /not valid JSON/);

  const scan = await scanRelease(A, v110.id, fakeOsv);
  assert.deepEqual(scan, { scanned: true, findings: 1, introduced: 1 });
  await scanRelease(A, v100.id, fakeOsv);
  const rescan = await scanRelease(A, v110.id, fakeOsv);
  assert.equal(rescan.scanned && rescan.introduced, 0, "rescan does not re-introduce");

  p = await withOrg(A.orgId, (tx) => loadPassport(tx, v110.id));
  assert.equal(p.findings.length, 1);
  assert.equal(p.completeness.items.find((i) => i.key === "vulnerability_review")?.state, "attention");

  const occ = p.findings[0].id;
  await rejectsWith(
    withOrg(A.orgId, (tx) => recordDecision(tx, { ...A, role: "ENGINEER" }, occ, { status: "NOT_AFFECTED", justification: "vulnerable_code_not_in_execute_path", statement: "template() is never called" })),
    /Only Security/,
  );
  await withOrg(A.orgId, (tx) => recordDecision(tx, { ...A, role: "ENGINEER" }, occ, { status: "UNDER_REVIEW", statement: "Checking whether template() is reachable" }));
  await withOrg(A.orgId, (tx) =>
    recordDecision(tx, secA, occ, { status: "NOT_AFFECTED", justification: "vulnerable_code_not_in_execute_path", statement: "We never call _.template; verified by grep and SEC-382.", ticketUrl: "https://jira.example.com/browse/SEC-382" }),
  );
  await withOrg(A.orgId, (tx) => recordRiskReview(tx, secA, v110.id, { outcome: "acceptable", summary: "No new attack surface; one dependency added (zod)." }));
  await withOrg(A.orgId, (tx) => attachDocument(tx, A, v110.id, { title: "Pentest summary Q3", kind: "security_test", url: "https://example.com/report" }));

  p = await withOrg(A.orgId, (tx) => loadPassport(tx, v110.id));
  assert.equal(p.findings[0].decisions.length, 2, "decision history retained");
  assert.equal(p.findings[0].status, "NOT_AFFECTED");
  assert.equal(p.completeness.items.find((i) => i.key === "approval")?.state, "missing");
  assert.equal(p.completeness.percent, 88);

  await rejectsWith(withOrg(A.orgId, (tx) => approveRelease(tx, { ...A, role: "ENGINEER" }, v110.id, { decision: "approved", expectedDigest: p.digest })), /cannot approve/);
  await rejectsWith(withOrg(A.orgId, (tx) => approveRelease(tx, secA, v110.id, { decision: "approved", expectedDigest: "sha256:" + "0".repeat(64) })), /changed while you were reviewing/);
  await withOrg(A.orgId, (tx) => approveRelease(tx, secA, v110.id, { decision: "approved", comment: "Ship it", expectedDigest: p.digest }));
  const approvedDigest = p.digest;
  p = await withOrg(A.orgId, (tx) => loadPassport(tx, v110.id));
  assert.equal(p.digest, approvedDigest, "approval does not change the digest");
  assert.equal(p.completeness.percent, 100);

  // New evidence after approval makes the approval stale.
  await withOrg(A.orgId, (tx) => attachDocument(tx, A, v110.id, { title: "Late note", kind: "other", content: "added after approval" }));
  p = await withOrg(A.orgId, (tx) => loadPassport(tx, v110.id));
  assert.notEqual(p.digest, approvedDigest);
  assert.equal(p.completeness.items.find((i) => i.key === "approval")?.state, "attention");

  // Export digest is independently recomputable from its basis.
  const exp = passportExport(p, { name: "Alice", email: "a@example.com" });
  assert.equal(exp.digest, `sha256:${sha256Hex(canonicalize(exp.verification.basis))}`);
  assert.equal(contentDigest(exp.verification.basis), p.digest);
  const vex = cyclonedxVex(p);
  assert.equal(vex.vulnerabilities[0].analysis.state, "not_affected");
  assert.equal(vex.vulnerabilities[0].analysis.justification, "code_not_reachable");

  // Diff v1.0.0 → v1.1.0
  const { diff } = await withOrg(A.orgId, (tx) => releaseDiff(tx, v100.id, v110.id));
  assert.deepEqual(diff.components.added.map((c) => c.name), ["zod"]);
  assert.deepEqual(diff.findings.statusChanged.map((s) => [s.from, s.to]), [["OPEN", "NOT_AFFECTED"]]);

  // Manual release path (no repository).
  const manual = await registerRelease(A, { productId, version: "2.0.0-firmware", commitSha: "3".repeat(40) });
  const mp = await withOrg(A.orgId, (tx) => loadPassport(tx, manual.id));
  assert.equal(mp.release.source, "manual");
});

test("tenant isolation: RLS hides other organizations even without filters", async () => {
  const seenByB = await withOrg(B.orgId, async (tx) => ({
    products: await tx.select().from(schema.products),
    releases: await tx.select().from(schema.releases),
    evidence: await tx.select().from(schema.evidence),
    audit: await tx.select().from(schema.auditEvents),
  }));
  assert.equal(seenByB.products.length, 0);
  assert.equal(seenByB.releases.length, 0);
  assert.equal(seenByB.evidence.length, 0);
  assert.ok(seenByB.audit.every((e) => e.organizationId === B.orgId));
  // Writes into another tenant are rejected by the policy's WITH CHECK.
  await rejectsWith(
    withOrg(B.orgId, (tx) => tx.insert(schema.products).values({ organizationId: A.orgId, slug: "evil", name: "Evil", requiredEvidence: ["sbom"] })),
    /row-level security/,
  );
  // Loading a foreign release id behaves as not found.
  const [rel] = await withOrg(A.orgId, (tx) => tx.select().from(schema.releases).limit(1));
  await rejectsWith(withOrg(B.orgId, (tx) => loadPassport(tx, rel.id)), /not found/);
  // Without org context nothing is visible at all (fail closed).
  const none = await systemDb().transaction(async (tx) => {
    await tx.execute(sql`set local role relaseal_app`);
    return tx.select().from(schema.releases);
  });
  assert.equal(none.length, 0);
});

test("history is append-only and the audit chain verifies", async () => {
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.vulnerabilityDecisions).set({ impactStatement: "rewritten" })), /append-only|permission denied/);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.delete(schema.auditEvents)), /permission denied|append-only/);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.evidence).set({ title: "edited" })), /permission denied/);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.delete(schema.releases)), /permission denied/);
  // Even the owner role cannot rewrite audit rows (trigger applies to all roles).
  await rejectsWith(systemDb().update(schema.auditEvents).set({ action: "x" }).where(eq(schema.auditEvents.organizationId, A.orgId)), /append-only/);
  const [{ broken }] = await withOrg(A.orgId, (tx) => tx.execute<{ broken: number | null }>(sql`select relaseal.verify_audit_chain(${A.orgId}::uuid) as broken`));
  assert.equal(broken, null);
  const actions = (await withOrg(A.orgId, (tx) => tx.select({ a: schema.auditEvents.action }).from(schema.auditEvents))).map((r) => r.a);
  for (const a of ["organization.created", "product.created", "repository.connected", "release.discovered", "sbom.imported", "vulnerability.detected", "vex.updated", "risk_decision.created", "evidence.captured", "approval.given"])
    assert.ok(actions.includes(a), `missing audit action ${a}`);
});

test("hardening: concurrent audit writers never fork the chain", async () => {
  await Promise.all(
    Array.from({ length: 25 }, (_, i) => withOrg(A.orgId, (tx) => audit(tx, A, "test.concurrent", "test", null, { i }))),
  );
  const [{ broken }] = await withOrg(A.orgId, (tx) => tx.execute<{ broken: number | null }>(sql`select relaseal.verify_audit_chain(${A.orgId}::uuid) as broken`));
  assert.equal(broken, null);
});

test("hardening: job dedupe keys are per organization", async () => {
  await withOrg(A.orgId, (tx) => enqueue(tx, A.orgId, "release.scan", { releaseId: "x" }, { dedupeKey: "scan:shared" }));
  await withOrg(B.orgId, (tx) => enqueue(tx, B.orgId, "release.scan", { releaseId: "x" }, { dedupeKey: "scan:shared" }));
  const n = await systemDb().execute<{ n: number }>(sql`select count(*)::int as n from relaseal.jobs where dedupe_key = 'scan:shared'`);
  assert.equal(n[0].n, 2);
});

test("hardening: superseded evidence cannot be reactivated; releases are column-restricted", async () => {
  const [old] = await withOrg(A.orgId, (tx) => tx.select().from(schema.evidence).where(eq(schema.evidence.status, "superseded")).limit(1));
  assert.ok(old, "fixture has superseded evidence");
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.evidence).set({ status: "active" }).where(eq(schema.evidence.id, old.id))), /cannot be reactivated/);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.releases).set({ version: "evil" })), /permission denied/);
  await rejectsWith(withOrg(A.orgId, (tx) => tx.update(schema.sboms).set({ rawSha256: "0".repeat(64) })), /permission denied/);
});

test("hardening: invitations require acceptance by the invited email", async () => {
  await inviteMember(A, "b@example.com", "ENGINEER");
  await rejectsWith(inviteMember({ ...A, role: "ADMIN" }, "x@example.com", "OWNER"), /Only owners/);
  const forB = await pendingInvitationsFor("B@example.com");
  assert.equal(forB.length, 1);
  await rejectsWith(acceptInvitation({ id: B.userId!, email: "someone-else@example.com" }, forB[0].id), /not found/);
  const org = await acceptInvitation({ id: B.userId!, email: "b@example.com" }, forB[0].id);
  assert.equal(org.id, A.orgId);
  assert.ok((await listMembers(A.orgId)).some((m) => m.userId === B.userId && m.role === "ENGINEER"));
  assert.equal((await pendingInvitationsFor("b@example.com")).length, 0);
});
