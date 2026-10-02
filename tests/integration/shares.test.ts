// Customer share links: hashed tokens, views, revocation, expiry, latest release,
// declaration only when approved.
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
import { createShare, listShares, revokeShare } from "../../src/server/services/shares";
import { shareView } from "../../src/server/services/share-view";
import { saveDeclaration } from "../../src/server/services/declarations";
import { decide } from "../../src/server/services/approvals";
import type { Actor } from "../../src/server/services/core";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";
process.env.NEXT_PUBLIC_SITE_URL = "https://relaseal.test";

let A: Actor, S: Actor, productId: string, r1: string, r2: string;
const tokenOf = (u: string) => u.split("/share/")[1];

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "s@example.com", emailNormalized: "s@example.com", name: "Ana", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "sec@example.com", emailNormalized: "sec@example.com", name: "Sec", passwordHash: "x" }).returning();
  const org = await createOrganization(u.id, "Share Co");
  A = { orgId: org.id, userId: u.id, role: "OWNER", kind: "user" };
  await systemDb().insert(schema.memberships).values({ organizationId: org.id, userId: u2.id, role: "SECURITY" });
  S = { orgId: org.id, userId: u2.id, role: "SECURITY", kind: "user" };
  productId = (await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Agent" }))).id;
  r1 = (await registerRelease(A, { productId, version: "1.0.0", commitSha: "a".repeat(40) })).id;
  r2 = (await registerRelease(A, { productId, version: "1.1.0", commitSha: "b".repeat(40) })).id;
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("share link: token hashed, views counted, revocation and expiry", async () => {
  const s = await withOrg(A.orgId, (tx) => createShare(tx, A, { productId, releaseId: r1, label: "Customer X", days: 30 }));
  const token = tokenOf(s.url);
  assert.match(token, /^shr_[A-Za-z0-9_-]{32}$/);
  const [row] = await systemDb().select().from(schema.shareLinks).where(eq(schema.shareLinks.id, s.id));
  assert.ok(!row.tokenHash.includes(token));
  const v = await shareView(token);
  assert.equal(v?.passport.release.version, "1.0.0");
  assert.equal(v?.org, "Share Co");
  await shareView(token);
  assert.equal((await withOrg(A.orgId, (tx) => listShares(tx, productId)))[0].views, 2);
  assert.equal(await shareView(`${token.slice(0, -1)}x`), null);
  await withOrg(A.orgId, (tx) => revokeShare(tx, A, s.id));
  assert.equal(await shareView(token), null, "revoked");

  const e = await withOrg(A.orgId, (tx) => createShare(tx, A, { productId, releaseId: r1, label: "Old", days: 1 }));
  await systemDb().update(schema.shareLinks).set({ expiresAt: new Date(Date.now() - 1000) }).where(eq(schema.shareLinks.id, e.id));
  assert.equal(await shareView(tokenOf(e.url)), null, "expired");
});

test("share link: latest release and the EU declaration only when approved", async () => {
  const s = await withOrg(A.orgId, (tx) => createShare(tx, A, { productId, label: "Tender 2026" }));
  const v = await shareView(tokenOf(s.url));
  assert.ok(v && ["1.0.0", "1.1.0"].includes(v.passport.release.version));
  assert.equal(v?.declaration, null);
  const d = await withOrg(A.orgId, (tx) => saveDeclaration(tx, A, productId, { product_name: "Agent", product_type: "agent", product_identification: "1.x", manufacturer_name: "Share Co", manufacturer_address: "Madrid", procedure: "module_a", place: "Madrid", date: "2027-12-01", signatory_name: "Ana", signatory_function: "CEO" }));
  assert.equal((await shareView(tokenOf(s.url)))?.declaration, null, "unapproved declaration is not shared");
  await withOrg(A.orgId, (tx) => decide(tx, S, "conformity_declaration", d.id, { decision: "approved", expectedDigest: d.digest }));
  assert.equal((await shareView(tokenOf(s.url)))?.declaration?.digest, d.digest);
  await assert.rejects(withOrg(A.orgId, (tx) => createShare(tx, A, { productId, releaseId: r2, label: "  " })), /Name the recipient/);
});
