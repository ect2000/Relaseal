// Phase 3 integration: API tokens, event outbox → webhook deliveries, assistant queries.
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
import { createApiToken, authenticateApiToken, revokeApiToken, apiActor } from "../../src/server/services/api-tokens";
import { createWebhookEndpoint } from "../../src/server/services/events";
import { answer } from "../../src/server/assistant/query";
import type { Actor } from "../../src/server/services/core";
import type { VulnerabilityProvider } from "../../src/server/providers/types";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";

let A: Actor, B: Actor, productId: string, releaseId: string;

const osv: VulnerabilityProvider = {
  id: "osv",
  query: async (qs) => qs.map((q) => (q.name === "log4j-core" ? [{ id: "GHSA-jfh8-c2jp-5v3q", aliases: ["CVE-2021-44228"], summary: "Log4Shell", severity: "CRITICAL" as const, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [], fixedVersions: ["2.15.0"] }] : [])),
};

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "p3@example.com", emailNormalized: "p3@example.com", name: "Ola", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "p3b@example.com", emailNormalized: "p3b@example.com", name: "Bo", passwordHash: "x" }).returning();
  A = { orgId: (await createOrganization(u.id, "Platform AB")).id, userId: u.id, role: "OWNER", kind: "user" };
  B = { orgId: (await createOrganization(u2.id, "Other AB")).id, userId: u2.id, role: "OWNER", kind: "user" };
  productId = (await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Logger Appliance" }))).id;
  await withOrg(A.orgId, (tx) => createWebhookEndpoint(tx, A, { url: "https://hooks.example.com/relaseal", events: ["release.created", "vulnerability.detected"] }));
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("API tokens: shown once, hashed, scoped, revocable", async () => {
  const { token, prefix } = await createApiToken(A, { name: "ci", scopes: ["write"] });
  assert.match(token, /^rsl_[0-9a-f]{8}_[A-Za-z0-9_-]{32}$/);
  const [row] = await systemDb().select().from(schema.apiTokens).where(eq(schema.apiTokens.prefix, prefix));
  assert.notEqual(row.tokenHash, token);
  assert.deepEqual(row.scopes, ["read", "write"], "write implies read");
  const p = await authenticateApiToken(`Bearer ${token}`);
  assert.equal(p?.orgId, A.orgId);
  assert.equal(apiActor(p!).kind, "api");
  assert.equal(await authenticateApiToken(`Bearer ${token}x`), null);
  assert.equal(await authenticateApiToken(token), null, "Bearer scheme required");
  await revokeApiToken(A, row.id);
  assert.equal(await authenticateApiToken(`Bearer ${token}`), null);
  await assert.rejects(revokeApiToken(B, row.id), /not found/i, "other orgs cannot revoke");
});

test("event outbox: domain changes queue signed deliveries for subscribed endpoints only", async () => {
  const { token } = await createApiToken(A, { name: "ci2", scopes: ["read", "write"] });
  const actor = apiActor((await authenticateApiToken(`Bearer ${token}`))!);
  const rel = await registerRelease(actor, { productId, version: "1.0.0", commitSha: "c".repeat(40) });
  releaseId = rel.id;
  await importSbom(actor, releaseId, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.5", components: [{ name: "log4j-core", version: "2.14.1", purl: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }] }), { source: "upload", sourceRef: "ci.json" });
  await scanRelease(actor, releaseId, osv);
  const events = await withOrg(A.orgId, (tx) => tx.select().from(schema.outboundEvents));
  assert.deepEqual(events.map((e) => e.type).sort(), ["release.created", "vulnerability.detected"]);
  const deliveries = await withOrg(A.orgId, (tx) => tx.select().from(schema.webhookDeliveriesOut));
  assert.equal(deliveries.length, 2);
  const jobs = await withOrg(A.orgId, (tx) => tx.select().from(schema.jobs).where(eq(schema.jobs.kind, "webhook.deliver")));
  assert.equal(jobs.length, 2);
  const [endpoint] = await withOrg(A.orgId, (tx) => tx.select().from(schema.webhookEndpoints));
  assert.match(endpoint.secretEnc, /^v1\./, "signing secret is encrypted at rest");
  // API actions are attributed to the token in the audit trail.
  const audits = await withOrg(A.orgId, (tx) => tx.select().from(schema.auditEvents).where(eq(schema.auditEvents.action, "release.created")));
  assert.match(audits[0].actorId ?? "", /^token:[0-9a-f]{8}$/);
  assert.equal(audits[0].actorType, "api");
  // Other tenants see none of it.
  assert.equal((await withOrg(B.orgId, (tx) => tx.select().from(schema.outboundEvents))).length, 0);
});

test("assistant answers from the graph with cited records", async () => {
  const affected = await withOrg(A.orgId, (tx) => answer(tx, "platform-ab", "Which releases are affected by CVE-2021-44228?"));
  assert.equal(affected.intent, "affected_releases");
  assert.equal(affected.records.length, 1);
  assert.match(affected.records[0].label, /Logger Appliance 1\.0\.0 — log4j-core@2\.14\.1/);
  const comp = await withOrg(A.orgId, (tx) => answer(tx, "platform-ab", "Which releases contain log4j?"));
  assert.equal(comp.intent, "releases_containing_component");
  const pending = await withOrg(A.orgId, (tx) => answer(tx, "platform-ab", "Which findings are awaiting a decision?"));
  assert.equal(pending.records[0].facts.severity, "CRITICAL");
  const why = await withOrg(A.orgId, (tx) => answer(tx, "platform-ab", "Why was CVE-2021-44228 marked not affected?"));
  assert.match(why.summary, /no decision has been recorded/);
  const other = await withOrg(B.orgId, (tx) => answer(tx, "other-ab", "Which releases are affected by CVE-2021-44228?"));
  assert.equal(other.records.length, 0, "assistant respects tenant isolation");
});

test("review fixes: separation of duties and token authority follow membership", async () => {
  const { saveRisk, riskRegister } = await import("../../src/server/services/risks");
  const { decide } = await import("../../src/server/services/approvals");
  const { changeMemberRole } = await import("../../src/server/services/orgs");
  // Single approver: self-approval allowed (recorded).
  await withOrg(A.orgId, (tx) => saveRisk(tx, A, productId, null, { title: "Log injection", asset: "Log pipeline", threat: "JNDI lookup", impact: 5, likelihood: 4, residualImpact: 5, residualLikelihood: 1 }));
  let [r] = await withOrg(A.orgId, (tx) => riskRegister(tx, productId));
  await withOrg(A.orgId, (tx) => decide(tx, A, "risk_revision", r.current.id, { decision: "approved", expectedDigest: r.current.digest }));
  // Second approver joins: authors can no longer approve their own revisions.
  const [u] = await systemDb().insert(schema.users).values({ email: "sec@example.com", emailNormalized: "sec@example.com", name: "Sec", passwordHash: "x" }).returning();
  await systemDb().insert(schema.memberships).values({ organizationId: A.orgId, userId: u.id, role: "SECURITY" });
  await withOrg(A.orgId, (tx) => saveRisk(tx, A, productId, r.id, { ...r.content, residualLikelihood: 2 }));
  [r] = await withOrg(A.orgId, (tx) => riskRegister(tx, productId));
  await assert.rejects(withOrg(A.orgId, (tx) => decide(tx, A, "risk_revision", r.current.id, { decision: "approved", expectedDigest: r.current.digest })), /Another approver/);
  await withOrg(A.orgId, (tx) => decide(tx, { orgId: A.orgId, userId: u.id, role: "SECURITY", kind: "user" }, "risk_revision", r.current.id, { decision: "approved", expectedDigest: r.current.digest }));
  // Tokens stop working when their creator loses admin rights.
  const [admin] = await systemDb().insert(schema.users).values({ email: "adm@example.com", emailNormalized: "adm@example.com", name: "Adm", passwordHash: "x" }).returning();
  await systemDb().insert(schema.memberships).values({ organizationId: A.orgId, userId: admin.id, role: "ADMIN" });
  const { token } = await createApiToken({ orgId: A.orgId, userId: admin.id, role: "ADMIN", kind: "user" }, { name: "admin token", scopes: ["read"] });
  assert.ok(await authenticateApiToken(`Bearer ${token}`));
  await changeMemberRole(A, admin.id, "VIEWER");
  assert.equal(await authenticateApiToken(`Bearer ${token}`), null);
  // Foreign parent ids are rejected under RLS.
  await assert.rejects(withOrg(B.orgId, (tx) => saveRisk(tx, B, productId, null, { title: "x risk", asset: "a", threat: "t", impact: 1, likelihood: 1, residualImpact: 1, residualLikelihood: 1 })), /Product not found/);
});

test("MFA: enrollment, replay protection, recovery codes, disable", async () => {
  const { startMfaEnrollment, confirmMfaEnrollment, verifySecondFactor, disableMfa } = await import("../../src/server/auth/mfa");
  const { hotp } = await import("../../src/server/auth/totp");
  const [u] = await systemDb().insert(schema.users).values({ email: "mfa@example.com", emailNormalized: "mfa@example.com", name: "Mo", passwordHash: "x" }).returning();
  const { secret, uri } = await startMfaEnrollment({ id: u.id, email: u.email });
  assert.match(uri, /^otpauth:\/\/totp\/Relaseal:mfa%40example\.com\?secret=/);
  const [pending] = await systemDb().select().from(schema.users).where(eq(schema.users.id, u.id));
  assert.ok(pending.totpPendingEnc && !pending.totpPendingEnc.includes(secret), "pending secret is encrypted at rest");
  await assert.rejects(confirmMfaEnrollment(u.id, "000000"), /not valid/);
  const step = Math.floor(Date.now() / 30_000);
  const codes = await confirmMfaEnrollment(u.id, hotp(secret, step));
  assert.equal(codes.length, 10);
  assert.equal(await verifySecondFactor(u.id, hotp(secret, step)), false, "a code cannot be reused");
  assert.equal(await verifySecondFactor(u.id, hotp(secret, step + 1)), true);
  assert.equal(await verifySecondFactor(u.id, codes[0]), true, "recovery code accepted once");
  assert.equal(await verifySecondFactor(u.id, codes[0]), false, "recovery code consumed");
  await disableMfa(u.id, codes[1]);
  const [off] = await systemDb().select().from(schema.users).where(eq(schema.users.id, u.id));
  assert.equal(off.totpEnabledAt, null);
});
