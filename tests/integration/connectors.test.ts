// Native connectors end to end: token connection (verified, sealed), repository
// connect by URL, release discovery, provider-aware evidence, per-connection webhooks,
// periodic sync scheduling, tenant isolation and disconnect.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import postgres from "postgres";
import { and, eq, sql } from "drizzle-orm";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { createProduct } from "../../src/server/services/products";
import { collectRelease, connectRepository, syncRepository } from "../../src/server/services/sync";
import { createTokenConnection, disconnectConnection, listConnections, rotateWebhookSecret, updateConnectionToken } from "../../src/server/services/connections";
import { handleProviderWebhook } from "../../src/server/services/provider-webhooks";
import { scheduleRepositorySyncs } from "../../src/server/services/lifecycle";
import { GitLabProvider } from "../../src/server/providers/gitlab";
import { open } from "../../src/server/crypto";
import type { Actor } from "../../src/server/services/core";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";

const GL = JSON.parse(readFileSync(new URL("../fixtures/providers/gitlab.json", import.meta.url), "utf8"));
const TOKEN = "glpat-integration-0001";

/** GitLab API double over real gitlab-runner payloads; rejects any other token. */
const gitlabFetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
  const u = new URL(String(input));
  const auth = new Headers(init.headers).get("authorization");
  const json = (v: unknown) => new Response(JSON.stringify(v), { status: 200 });
  if (auth !== `Bearer ${TOKEN}`) return new Response("{}", { status: 401 });
  const p = u.pathname + u.search;
  if (p === "/api/v4/user") return json({ username: "release-bot" });
  if (/^\/api\/v4\/projects\/[^/]+$/.test(u.pathname)) return json(GL.project);
  if (/\/releases\?/.test(p)) return json(GL.releases);
  if (/\/releases\/[^/]+$/.test(u.pathname)) return json(GL.releases.find((r: { tag_name: string }) => u.pathname.endsWith(encodeURIComponent(r.tag_name))) ?? {});
  if (/\/repository\/commits\//.test(p)) return json(GL.commit);
  if (/\/pipelines\?sha=/.test(p)) return json(GL.pipelines);
  if (/\/pipelines\/\d+\/jobs/.test(p)) return json([{ id: 11, name: "dependency_scanning", stage: "test", status: "success", web_url: "https://gitlab.com/j/11", finished_at: "2026-09-01T00:00:00Z" }]);
  return new Response("{}", { status: 404 });
}) as typeof fetch;

const factory = () => new GitLabProvider("https://gitlab.com", TOKEN, gitlabFetch);

let A: Actor, B: Actor, productId: string, connId: string, secret: string, repoId: string;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "cx@example.com", emailNormalized: "cx@example.com", name: "Ana", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "cx2@example.com", emailNormalized: "cx2@example.com", name: "Bo", passwordHash: "x" }).returning();
  A = { orgId: (await createOrganization(u.id, "Runner Co")).id, userId: u.id, role: "OWNER", kind: "user" };
  B = { orgId: (await createOrganization(u2.id, "Other Co")).id, userId: u2.id, role: "OWNER", kind: "user" };
  productId = (await withOrg(A.orgId, (tx) => createProduct(tx, A, { name: "Runner" }))).id;
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

test("token connection: verified before saving, sealed at rest, private hosts refused", async () => {
  await assert.rejects(createTokenConnection(A, { provider: "gitlab", baseUrl: "https://gitlab.com", token: "glpat-wrong-token" }, { fetchImpl: gitlabFetch }), /did not accept/);
  await assert.rejects(createTokenConnection(A, { provider: "gitlab", baseUrl: "https://10.1.2.3", token: TOKEN }, { fetchImpl: gitlabFetch }), /Private or local/);
  await assert.rejects(createTokenConnection(A, { provider: "gitlab", baseUrl: "http://gitlab.com", token: TOKEN }, { fetchImpl: gitlabFetch }), /https/);
  await assert.rejects(createTokenConnection(A, { provider: "svn", token: TOKEN }), /Unknown provider/);

  const c = await createTokenConnection(A, { provider: "gitlab", baseUrl: "https://gitlab.com/", token: TOKEN }, { fetchImpl: gitlabFetch });
  connId = c.id;
  secret = c.webhookSecret;
  assert.match(c.webhookUrl, new RegExp(`/api/webhooks/gitlab/${c.id}$`));
  const [row] = await systemDb().select().from(schema.providerConnections).where(eq(schema.providerConnections.id, c.id));
  assert.equal(row.baseUrl, "https://gitlab.com");
  assert.equal(row.externalAccount, "release-bot");
  assert.equal(row.displayName, "GitLab (release-bot)");
  assert.ok(!row.credentialsEnc!.includes(TOKEN) && !row.webhookSecretEnc!.includes(secret), "sealed, not plaintext");
  assert.equal(open(row.credentialsEnc!, process.env.APP_SECRET!), TOKEN);

  const listed = await listConnections(A.orgId);
  assert.equal(listed.length, 1);
  assert.ok(!("credentialsEnc" in listed[0]) && !("webhookSecretEnc" in listed[0]), "secrets never selected for display");
  assert.equal((await listConnections(B.orgId)).length, 0, "tenant isolated");
  await assert.rejects(rotateWebhookSecret(B, c.id), /not found/i, "other org cannot touch the connection");
  await assert.rejects(updateConnectionToken(A, c.id, "glpat-wrong-token", { fetchImpl: gitlabFetch }), /did not accept/);
});

test("repository by URL on the connection's host; discovery and provider-aware evidence", async () => {
  await assert.rejects(connectRepository(A, productId, "https://github.com/gitlab-org/gitlab-runner", connId, factory), /Enter the repository as/);
  const repo = await connectRepository(A, productId, "https://gitlab.com/gitlab-org/gitlab-runner/-/releases", connId, factory);
  repoId = repo.id;
  assert.equal(repo.provider, "gitlab");
  assert.equal(repo.externalId, "250833");
  assert.equal(repo.fullName, "gitlab-org/gitlab-runner");
  await assert.rejects(connectRepository(B, productId, "gitlab-org/gitlab-runner", connId, factory), /not found/i, "B cannot use A's product or connection");

  const s = await syncRepository(A, repo.id, factory);
  assert.deepEqual(s, { seen: 2, discovered: 2 });
  const [rel] = await withOrg(A.orgId, (tx) => tx.select().from(schema.releases).where(and(eq(schema.releases.repositoryId, repo.id), eq(schema.releases.version, "v19.4.1"))));
  const out = await collectRelease(A, rel.id, factory);
  assert.equal(out.collected, true);
  const ev = await withOrg(A.orgId, (tx) => tx.select().from(schema.evidence).where(eq(schema.evidence.releaseId, rel.id)));
  const types = new Map(ev.map((e) => [e.type, e]));
  assert.equal(types.get("SOURCE_SNAPSHOT")?.externalId, GL.commit.id);
  assert.equal(types.get("RELEASE_METADATA")?.sourceType, "gitlab_release");
  assert.match(types.get("RELEASE_METADATA")!.title, /^GitLab release/);
  assert.equal(types.get("CI_RUN")?.sourceType, "gitlab_ci_run");
  assert.equal(types.get("CHECK_RUN")?.source, "gitlab");
  const builds = await withOrg(A.orgId, (tx) => tx.select().from(schema.builds).where(eq(schema.builds.releaseId, rel.id)));
  assert.ok(builds.length > 0 && builds.every((b) => b.provider === "gitlab"));
});

test("per-connection webhooks: token checked, tag push creates a release, replay deduplicated", async () => {
  const body = JSON.stringify({ object_kind: "tag_push", ref: "refs/tags/v20.0.0", after: "a".repeat(40), project_id: 250833 });
  const h = (token: string, uuid: string) => new Headers({ "x-gitlab-token": token, "x-gitlab-event-uuid": uuid, "x-gitlab-event": "Tag Push Hook" });

  assert.equal((await handleProviderWebhook("gitlab", connId, h("wrong", "d-0"), body)).status, 401);
  assert.equal((await handleProviderWebhook("bitbucket", connId, h(secret, "d-0"), body)).status, 404, "provider must match the connection");
  assert.equal((await handleProviderWebhook("gitlab", "not-a-uuid", h(secret, "d-0"), body)).status, 404);

  const first = await handleProviderWebhook("gitlab", connId, h(secret, "d-1"), body);
  assert.deepEqual([first.status, first.result], [200, "queued 1 release(s), 0 re-collection(s)"]);
  const [rel] = await withOrg(A.orgId, (tx) => tx.select().from(schema.releases).where(and(eq(schema.releases.productId, productId), eq(schema.releases.version, "v20.0.0"))));
  assert.ok(rel, "release created from the tag push");
  const jobs = await systemDb().select().from(schema.jobs).where(and(eq(schema.jobs.kind, "release.collect"), sql`${schema.jobs.payload}->>'releaseId' = ${rel.id}`));
  assert.equal(jobs.length, 1, "collection queued");

  assert.equal((await handleProviderWebhook("gitlab", connId, h(secret, "d-1"), body)).result, "duplicate");
  const other = JSON.stringify({ object_kind: "tag_push", ref: "refs/tags/v1", after: "a".repeat(40), project_id: 999 });
  assert.equal((await handleProviderWebhook("gitlab", connId, h(secret, "d-2"), other)).result, "ignored untracked repository");

  // CI completion re-collects releases at that commit.
  const ci = JSON.stringify({ object_kind: "pipeline", object_attributes: { status: "success", sha: GL.commit.id }, project: { id: 250833 } });
  assert.equal((await handleProviderWebhook("gitlab", connId, h(secret, "d-3"), ci)).result, "queued 0 release(s), 1 re-collection(s)");

  // A rotated secret invalidates the old one.
  const rotated = await rotateWebhookSecret(A, connId);
  assert.equal((await handleProviderWebhook("gitlab", connId, h(secret, "d-4"), body)).status, 401);
  assert.equal((await handleProviderWebhook("gitlab", connId, h(rotated.webhookSecret, "d-4"), body)).status, 200);
  secret = rotated.webhookSecret;
});

test("periodic sync schedules stale repositories; disconnect stops sync and webhooks", async () => {
  await systemDb().update(schema.repositories).set({ lastSyncedAt: new Date(Date.now() - 7 * 3600_000) }).where(eq(schema.repositories.id, repoId));
  await systemDb().delete(schema.jobs).where(eq(schema.jobs.kind, "repository.sync"));
  assert.equal(await scheduleRepositorySyncs(6), 1);

  await assert.rejects(disconnectConnection(B, connId), /not found/i);
  await disconnectConnection(A, connId);
  const [row] = await systemDb().select().from(schema.providerConnections).where(eq(schema.providerConnections.id, connId));
  assert.deepEqual([row.status, row.credentialsEnc, row.webhookSecretEnc], ["removed", null, null]);
  const [repo] = await systemDb().select().from(schema.repositories).where(eq(schema.repositories.id, repoId));
  assert.equal(repo.status, "disconnected");
  const body = JSON.stringify({ object_kind: "tag_push", ref: "refs/tags/v21.0.0", after: "a".repeat(40), project_id: 250833 });
  assert.equal((await handleProviderWebhook("gitlab", connId, new Headers({ "x-gitlab-token": secret }), body)).status, 404);
  await systemDb().delete(schema.jobs).where(eq(schema.jobs.kind, "repository.sync"));
  assert.equal(await scheduleRepositorySyncs(6), 0);
  assert.equal((await listConnections(A.orgId)).length, 0);
});
