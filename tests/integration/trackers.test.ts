// Jira / Linear: connection verified and sealed, issues created once per item, status
// sync, auto-creation for new critical findings. Simulated APIs.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import { eq } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { registerRelease } from "../../src/server/services/sync";
import { importSbom } from "../../src/server/services/sbom";
import { scanRelease } from "../../src/server/services/scan";
import { autoCreateIssues, createIssueFor, saveTracker, syncIssueStatuses } from "../../src/server/services/trackers";
import type { Actor } from "../../src/server/services/core";
import type { VulnerabilityProvider } from "../../src/server/providers/types";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";
process.env.NEXT_PUBLIC_SITE_URL = "https://relaseal.test";

let A: Actor, slug: string, releaseId: string;
const created: Record<string, unknown>[] = [];
let jiraStatus = { name: "To Do", key: "new" };

const jira = (async (input: string | URL | Request, init: RequestInit = {}) => {
  const u = new URL(String(input));
  if (new Headers(init.headers).get("authorization") !== `Basic ${Buffer.from("sec@acme.example:tok").toString("base64")}`) return new Response("{}", { status: 401 });
  if (u.pathname === "/rest/api/2/myself") return new Response(JSON.stringify({ emailAddress: "sec@acme.example" }));
  if (u.pathname === "/rest/api/2/project/SEC") return new Response(JSON.stringify({ key: "SEC" }));
  if (u.pathname === "/rest/api/2/issue" && init.method === "POST") {
    const body = JSON.parse(String(init.body));
    created.push(body);
    return new Response(JSON.stringify({ id: String(10000 + created.length), key: `SEC-${created.length}` }), { status: 201 });
  }
  const m = /^\/rest\/api\/2\/issue\/([^/]+)$/.exec(u.pathname);
  if (m) return new Response(JSON.stringify({ id: "1", key: m[1], fields: { status: { name: jiraStatus.name, statusCategory: { key: jiraStatus.key } } } }));
  return new Response("{}", { status: 404 });
}) as typeof fetch;

const osv = (severity: "CRITICAL" | "LOW"): VulnerabilityProvider => ({
  id: "osv",
  query: async (qs) => qs.map((q) => (q.name === "lib" ? [{ id: `GHSA-${severity.toLowerCase()}-0001`, aliases: [severity === "CRITICAL" ? "CVE-2026-1111" : "CVE-2026-2222"], summary: "Bug", severity, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [], fixedVersions: ["2.0.0"] }] : [])),
});

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "t@example.com", emailNormalized: "t@example.com", name: "Ana", passwordHash: "x" }).returning();
  const org = await createOrganization(u.id, "Tracker Co");
  slug = org.slug;
  A = { orgId: org.id, userId: u.id, role: "OWNER", kind: "user" };
  const p = await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Agent" }));
  releaseId = (await registerRelease(A, { productId: p.id, version: "1.0.0", commitSha: "a".repeat(40) })).id;
  await importSbom(A, releaseId, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ name: "lib", version: "1.0.0" }] }), { source: "upload", sourceRef: "s.json" });
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("Jira: verified connection, one issue per finding, status sync to done", async () => {
  await assert.rejects(withOrg(A.orgId, (tx) => saveTracker(tx, A, { provider: "jira", baseUrl: "https://acme.atlassian.net", projectKey: "SEC", credential: "sec@acme.example:wrong" }, jira)), /Could not connect/);
  await withOrg(A.orgId, (tx) => saveTracker(tx, A, { provider: "jira", baseUrl: "https://acme.atlassian.net", projectKey: "SEC", credential: "sec@acme.example:tok" }, jira));
  const [conn] = await systemDb().select().from(schema.trackerConnections).where(eq(schema.trackerConnections.organizationId, A.orgId));
  assert.ok(!conn.credentialsEnc.includes("tok"), "credential sealed");

  await scanRelease(A, releaseId, osv("LOW"));
  const [occ] = await withOrg(A.orgId, (tx) => tx.select().from(schema.vulnerabilityOccurrences));
  const l1 = await createIssueFor(A, slug, "vulnerability_occurrence", occ.id, jira);
  assert.equal(l1.issueKey, "SEC-1");
  assert.match(String((created[0].fields as { summary: string }).summary), /\[LOW\] CVE-2026-2222 in lib@1\.0\.0 \(Agent 1\.0\.0\)/);
  assert.match(String((created[0].fields as { description: string }).description), /https:\/\/relaseal\.test\/app\/.*tab=vulnerabilities/);
  const l2 = await createIssueFor(A, slug, "vulnerability_occurrence", occ.id, jira);
  assert.equal(l2.id, l1.id, "idempotent");
  assert.equal(created.length, 1);

  await systemDb().update(schema.issueLinks).set({ syncedAt: new Date(Date.now() - 2 * 3600_000) });
  jiraStatus = { name: "Done", key: "done" };
  assert.equal(await syncIssueStatuses(100, jira), 1);
  const [link] = await systemDb().select().from(schema.issueLinks).where(eq(schema.issueLinks.id, l1.id));
  assert.deepEqual([link.status, link.statusCategory], ["Done", "done"]);
  assert.equal(await syncIssueStatuses(100, jira), 0, "done issues are not polled again");
});

test("auto-create for new critical findings only", async () => {
  await withOrg(A.orgId, (tx) => saveTracker(tx, A, { provider: "jira", baseUrl: "https://acme.atlassian.net", projectKey: "SEC/Bug", autoCreateSeverity: "CRITICAL" }, jira));
  await scanRelease(A, releaseId, osv("CRITICAL"));
  assert.equal(await autoCreateIssues(20, jira), 1);
  assert.equal((created.at(-1)!.fields as { issuetype: { name: string } }).issuetype.name, "Bug");
  assert.equal(await autoCreateIssues(20, jira), 0, "not twice");
});

test("vulnerability inventory pages over vulnerabilities, not rows", async () => {
  const { orgVulnerabilities } = await import("../../src/server/services/queries");
  const p1 = await withOrg(A.orgId, (tx) => orgVulnerabilities(tx, { page: 1, pageSize: 1 }));
  assert.equal(p1.total, 2);
  assert.equal(p1.groups.length, 1);
  assert.equal(p1.groups[0].severity, "CRITICAL", "most severe first");
  const p2 = await withOrg(A.orgId, (tx) => orgVulnerabilities(tx, { page: 2, pageSize: 1 }));
  assert.equal(p2.groups[0].severity, "LOW");
  assert.equal((await withOrg(A.orgId, (tx) => orgVulnerabilities(tx, { page: 3, pageSize: 1 }))).groups.length, 0);
});
