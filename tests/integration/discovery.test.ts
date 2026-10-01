// Discovery + bulk import, managed webhooks and OAuth token refresh against a real database.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import { and, eq, sql } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { createTokenConnection } from "../../src/server/services/connections";
import { discoverRepositories, importRepositories, listDiscovered, pendingCounts, setDiscoveredStatus, updateDiscoverySettings } from "../../src/server/services/discovery";
import { ensureRepositoryWebhook } from "../../src/server/services/managed-webhooks";
import { oauthCredential, saveOAuthConnection } from "../../src/server/services/oauth";
import { oauthApp } from "../../src/server/oauth/apps";
import { resetEnvCache } from "../../src/server/env";
import { GitLabProvider } from "../../src/server/providers/gitlab";
import type { Actor } from "../../src/server/services/core";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";
process.env.NEXT_PUBLIC_SITE_URL = "https://relaseal.test";
process.env.GITLAB_OAUTH_CLIENT_ID = "cid";
process.env.GITLAB_OAUTH_CLIENT_SECRET = "csecret";
resetEnvCache();

const TOKEN = "glpat-discovery-0001";
const project = (id: number, path: string) => ({ id, path_with_namespace: path, default_branch: "main", web_url: `https://gitlab.com/${path}`, visibility: "private" });
let visible = [project(1, "acme/agent"), project(2, "acme/api"), project(3, "other/api")];
const hooks: Record<string, { id: number; url: string }[]> = {};
let hooksForbidden = false;

const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });
const gitlabFetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
  const u = new URL(String(input));
  if (new Headers(init.headers).get("authorization") !== `Bearer ${TOKEN}`) return json({}, 401);
  const method = init.method ?? "GET";
  const p = u.pathname;
  if (p === "/api/v4/user") return json({ username: "bot" });
  if (p === "/api/v4/projects") return json(Number(u.searchParams.get("page")) === 1 ? visible : []);
  const hookMatch = /^\/api\/v4\/projects\/([^/]+)\/hooks(?:\/(\d+))?$/.exec(p);
  if (hookMatch) {
    if (hooksForbidden) return json({ message: "403 Forbidden" }, 403);
    const key = decodeURIComponent(hookMatch[1]);
    hooks[key] ??= [];
    if (method === "GET") return json(hooks[key]);
    const body = JSON.parse(String(init.body));
    if (method === "POST") {
      const h = { id: hooks[key].length + 100, url: body.url };
      hooks[key].push(h);
      return json(h, 201);
    }
    return json({ id: Number(hookMatch[2]) });
  }
  return json({}, 404);
}) as typeof fetch;
const factory = () => new GitLabProvider("https://gitlab.com", TOKEN, gitlabFetch);

let A: Actor, B: Actor, connId: string;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "d@example.com", emailNormalized: "d@example.com", name: "Ana", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "d2@example.com", emailNormalized: "d2@example.com", name: "Bo", passwordHash: "x" }).returning();
  A = { orgId: (await createOrganization(u.id, "Acme")).id, userId: u.id, role: "OWNER", kind: "user" };
  B = { orgId: (await createOrganization(u2.id, "Other")).id, userId: u2.id, role: "OWNER", kind: "user" };
  connId = (await createTokenConnection(A, { provider: "gitlab", baseUrl: "https://gitlab.com", token: TOKEN }, { fetchImpl: gitlabFetch })).id;
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

const rowsOf = async (status?: string) => (await listDiscovered(A.orgId, { connectionId: connId, status })).sort((a, b) => a.fullName.localeCompare(b.fullName));

test("discovery records every visible repository once and notifies", async () => {
  assert.deepEqual(await discoverRepositories(A.orgId, connId, factory), { seen: 3, added: 3, imported: 0 });
  assert.deepEqual((await rowsOf("pending")).map((r) => r.fullName), ["acme/agent", "acme/api", "other/api"]);
  assert.deepEqual(await discoverRepositories(A.orgId, connId, factory), { seen: 3, added: 0, imported: 0 }, "idempotent");
  assert.equal((await pendingCounts(A.orgId)).get(connId), 3);
  assert.equal((await pendingCounts(B.orgId)).size, 0, "tenant isolated");
  const events = await systemDb().select().from(schema.outboundEvents).where(and(eq(schema.outboundEvents.organizationId, A.orgId), eq(schema.outboundEvents.type, "repositories.discovered")));
  assert.equal(events.length, 1, "one notification for the first batch only");
  assert.equal((events[0].payload as { count: number }).count, 3);
});

test("one-click import: one product per repository; same names are namespaced; jobs queued", async () => {
  const [agent, api, otherApi] = await rowsOf("pending");
  assert.deepEqual(await importRepositories(B, [agent.id]), { imported: 0, productsCreated: 0 }, "RLS: other org cannot import A's rows");
  const r = await importRepositories(A, [agent.id, api.id, otherApi.id]);
  assert.deepEqual(r, { imported: 3, productsCreated: 3 });
  const prods = await withOrg(A.orgId, (tx) => tx.select({ name: schema.products.name }).from(schema.products).orderBy(schema.products.name));
  assert.deepEqual(prods.map((p) => p.name), ["agent", "api", "other/api"]);
  const imported = await rowsOf("imported");
  assert.equal(imported.length, 3);
  assert.ok(imported.every((i) => i.productSlug));
  const jobs = await systemDb().select({ kind: schema.jobs.kind }).from(schema.jobs).where(eq(schema.jobs.organizationId, A.orgId));
  assert.equal(jobs.filter((j) => j.kind === "repository.sync").length, 3);
  assert.equal(jobs.filter((j) => j.kind === "repository.webhook").length, 3, "managed webhooks queued");
  assert.deepEqual(await importRepositories(A, [agent.id]), { imported: 0, productsCreated: 0 }, "re-import is a no-op");
});

test("import into an existing product, ignore/restore, and repositories that disappear", async () => {
  visible = [...visible, project(4, "acme/firmware"), project(5, "acme/tools")];
  await discoverRepositories(A.orgId, connId, factory);
  const pending = await rowsOf("pending");
  assert.deepEqual(pending.map((p) => p.fullName), ["acme/firmware", "acme/tools"]);
  const target = await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Gateway" }));
  assert.equal((await importRepositories(A, [pending[0].id], { productId: target.id })).productsCreated, 0);
  const repos = await withOrg(A.orgId, (tx) => tx.select().from(schema.repositories).where(eq(schema.repositories.productId, target.id)));
  assert.deepEqual(repos.map((r) => r.fullName), ["acme/firmware"]);

  assert.equal(await setDiscoveredStatus(A, [pending[1].id], "ignored"), 1);
  assert.equal(await setDiscoveredStatus(B, [pending[1].id], "pending"), 0, "RLS: other org changes nothing");
  assert.equal(await setDiscoveredStatus(A, [pending[1].id], "pending"), 1);

  visible = visible.filter((v) => v.path_with_namespace !== "acme/tools");
  await discoverRepositories(A.orgId, connId, factory);
  assert.equal((await rowsOf("gone")).map((r) => r.fullName).join(), "acme/tools");
  visible = [...visible, project(5, "acme/tools")];
  await discoverRepositories(A.orgId, connId, factory);
  assert.equal((await rowsOf("pending")).map((r) => r.fullName).join(), "acme/tools", "back to pending when visible again");
});

test("filters and automatic import", async () => {
  await updateDiscoverySettings(A, connId, { autoDiscover: true, autoImport: true, manageWebhooks: true, discoverFilter: "acme/" });
  visible = [...visible, project(6, "acme/new-service"), project(7, "outsider/thing")];
  const r = await discoverRepositories(A.orgId, connId, factory);
  assert.equal(r.imported, 1, "only newly found repositories are imported automatically (acme/tools stays pending)");
  const names = (await rowsOf("imported")).map((x) => x.fullName);
  assert.ok(names.includes("acme/new-service"));
  assert.ok(!(await rowsOf()).some((x) => x.fullName === "outsider/thing"), "filtered out");
});

test("managed webhooks: created with the connection secret; permission problems recorded", async () => {
  const [repo] = await withOrg(A.orgId, (tx) => tx.select().from(schema.repositories).where(eq(schema.repositories.fullName, "acme/agent")));
  const state = await ensureRepositoryWebhook(A.orgId, repo.id, factory);
  assert.equal(state?.status, "active");
  assert.equal(hooks["acme/agent"][0].url, `https://relaseal.test/api/webhooks/gitlab/${connId}`);
  await ensureRepositoryWebhook(A.orgId, repo.id, factory);
  assert.equal(hooks["acme/agent"].length, 1, "idempotent");
  const [stored] = await systemDb().select({ metadata: schema.repositories.metadata }).from(schema.repositories).where(eq(schema.repositories.id, repo.id));
  assert.equal((stored.metadata as { webhook: { status: string } }).webhook.status, "active");

  hooksForbidden = true;
  const [api] = await withOrg(A.orgId, (tx) => tx.select().from(schema.repositories).where(eq(schema.repositories.fullName, "acme/api")));
  const failed = await ensureRepositoryWebhook(A.orgId, api.id, factory);
  assert.equal(failed?.status, "failed");
  assert.match(failed!.error!, /api scope and the Maintainer role/);
  hooksForbidden = false;
});

test("OAuth: refresh before expiry, once under concurrency, rotated tokens persisted, revocation surfaced", async () => {
  let refreshCalls = 0;
  let validRefresh = "r-0";
  const tokenFetch = (async (_input: string | URL | Request, init: RequestInit = {}) => {
    const form = new URLSearchParams(String(init.body));
    if (form.get("grant_type") !== "refresh_token") return json({ error: "unsupported_grant_type" }, 400);
    await new Promise((r) => setTimeout(r, 50));
    if (form.get("refresh_token") !== validRefresh) return json({ error: "invalid_grant" }, 400);
    refreshCalls++;
    validRefresh = `r-${refreshCalls}`;
    return json({ access_token: `a-${refreshCalls}`, refresh_token: validRefresh, expires_in: 7200 });
  }) as typeof fetch;

  const app = oauthApp("gitlab")!;
  const saved = await saveOAuthConnection(A, { app, baseUrl: "https://gitlab.com", tokens: { access: "a-0", refresh: "r-0", expiresAt: Date.now() + 30_000, scope: "read_api" }, account: "ana", hooks: true });
  assert.equal(saved.created, true);
  const load = async () => (await systemDb().select().from(schema.providerConnections).where(eq(schema.providerConnections.id, saved.id)))[0];
  const conn = await load();
  assert.equal(conn.mode, "oauth");
  const c = { id: conn.id, organizationId: conn.organizationId, provider: conn.provider, credentialsEnc: conn.credentialsEnc! };

  // Two jobs refresh at the same time: one refresh, both get the new token.
  const [t1, t2] = await Promise.all([oauthCredential(c, tokenFetch).bearer(), oauthCredential(c, tokenFetch).bearer()]);
  assert.deepEqual([t1, t2, refreshCalls], ["a-1", "a-1", 1]);
  const after1 = await load();
  assert.notEqual(after1.credentialsEnc, conn.credentialsEnc, "rotated tokens stored");
  assert.equal(await oauthCredential({ ...c, credentialsEnc: after1.credentialsEnc! }, tokenFetch).bearer(), "a-1", "fresh token used without refreshing");

  // Re-authorizing the same account updates the connection in place.
  const again = await saveOAuthConnection(A, { app, baseUrl: "https://gitlab.com", tokens: { access: "x", refresh: "y", expiresAt: Date.now() - 1000, scope: null }, account: "ana", hooks: false });
  assert.deepEqual([again.id, again.created], [saved.id, false]);
  const reauth = await load();
  await assert.rejects(oauthCredential({ ...c, credentialsEnc: reauth.credentialsEnc! }, tokenFetch).bearer(), /revoked or expired/);
  assert.match((await load()).lastError ?? "", /Reconnect/);
  const n = await systemDb().select({ n: sql<number>`count(*)::int` }).from(schema.providerConnections).where(eq(schema.providerConnections.mode, "oauth"));
  assert.equal(n[0].n, 1);
});
