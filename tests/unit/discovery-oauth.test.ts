import { test } from "node:test";
import assert from "node:assert/strict";
import { GitLabProvider } from "../../src/server/providers/gitlab";
import { BitbucketProvider } from "../../src/server/providers/bitbucket";
import { BitbucketDcProvider } from "../../src/server/providers/bitbucket-dc";
import { AzureDevOpsProvider } from "../../src/server/providers/azure-devops";
import { GiteaProvider } from "../../src/server/providers/gitea";
import { GitHubProvider } from "../../src/server/providers/github/provider";
import { matchesFilter, parseFilter } from "../../src/server/domain/discovery-filter";
import { buildAuthorizeUrl, exchangeCode, refreshTokens, type OAuthApp } from "../../src/server/oauth/apps";
import { ProviderError } from "../../src/server/providers/types";

interface Call { method: string; url: string; auth: string | null; body: string | null }

/** Fake fetch: handler receives (method, path+search, body) and returns JSON or a Response. */
function fake(handler: (method: string, path: string, body: unknown) => unknown, calls: Call[] = []) {
  return (async (input: string | URL | Request, init: RequestInit = {}) => {
    const u = new URL(input instanceof Request ? input.url : String(input));
    const method = init.method ?? "GET";
    const body = typeof init.body === "string" ? init.body : null;
    calls.push({ method, url: u.toString(), auth: new Headers(init.headers).get("authorization"), body });
    let parsed: unknown = body;
    try {
      parsed = body ? JSON.parse(body) : null;
    } catch {
      /* form body */
    }
    const out = handler(method, u.pathname + u.search, parsed);
    if (out instanceof Response) return out;
    if (out === undefined) return new Response("{}", { status: 404 });
    return new Response(JSON.stringify(out), { status: method === "POST" ? 201 : 200 });
  }) as typeof fetch;
}

const project = (id: number, path: string) => ({ id, path_with_namespace: path, default_branch: "main", web_url: `https://gitlab.com/${path}`, visibility: "private" });

test("discovery listing paginates on every provider", async () => {
  // GitLab: pages of 100 until a short page.
  const gl = new GitLabProvider("https://gitlab.com", "t0ken-123", fake((_m, p) => {
    const page = Number(new URLSearchParams(p.split("?")[1]).get("page"));
    if (p.startsWith("/api/v4/projects?")) return Array.from({ length: page === 1 ? 100 : 7 }, (_, i) => project(page * 1000 + i, `acme/r${page}-${i}`));
  }));
  assert.equal((await gl.listRepositories("", 2000)).length, 107);

  // Bitbucket: follows "next".
  const bbRepo = (n: number) => ({ uuid: `{${n}}`, full_name: `ws/r${n}`, links: { html: { href: `https://bitbucket.org/ws/r${n}` } }, is_private: true });
  const bb = new BitbucketProvider("ATCTT-token", fake((_m, p) => {
    if (p.includes("page=2")) return { values: [bbRepo(3)] };
    if (p.startsWith("/2.0/repositories?")) return { values: [bbRepo(1), bbRepo(2)], next: "https://api.bitbucket.org/2.0/repositories?role=member&page=2" };
  }));
  assert.deepEqual((await bb.listRepositories("", 2000)).map((r) => r.fullName), ["ws/r1", "ws/r2", "ws/r3"]);
  // A "next" link to another origin is refused, never followed with credentials.
  const evil = new BitbucketProvider("ATCTT-token", fake((_m, p) => (p.startsWith("/2.0/repositories?") ? { values: [], next: "https://evil.example/steal" } : undefined)));
  await assert.rejects(evil.listRepositories("", 2000), /cross-origin/);

  // Bitbucket Data Center: start / nextPageStart / isLastPage.
  const dcRepo = (n: number) => ({ id: n, slug: `r${n}`, project: { key: "P" }, links: { self: [{ href: `https://bb.acme.com/projects/P/repos/r${n}/browse` }] } });
  const dc = new BitbucketDcProvider("https://bb.acme.com", "tok-1234", fake((_m, p) => {
    const start = Number(new URLSearchParams(p.split("?")[1]).get("start"));
    if (p.startsWith("/rest/api/1.0/repos?")) return start === 0 ? { values: [dcRepo(1), dcRepo(2)], isLastPage: false, nextPageStart: 2 } : { values: [dcRepo(3)], isLastPage: true };
  }));
  assert.equal((await dc.listRepositories("", 2000)).length, 3);

  // Gitea with a token lists /user/repos (organization and collaborator repositories too).
  const gtRepo = (n: number) => ({ id: n, full_name: `o/r${n}`, name: `r${n}`, owner: { login: "o" }, html_url: `https://codeberg.org/o/r${n}` });
  const gt = new GiteaProvider("https://codeberg.org", "gt-token-1", fake((_m, p) => {
    const page = Number(new URLSearchParams(p.split("?")[1]).get("page"));
    if (p.startsWith("/api/v1/user/repos?")) return page === 1 ? Array.from({ length: 50 }, (_, i) => gtRepo(i)) : [gtRepo(99)];
  }));
  assert.equal((await gt.listRepositories("", 2000)).length, 51);

  // GitHub App installations list the installation's repositories.
  const ghRepo = (n: number) => ({ id: n, name: `r${n}`, full_name: `o/r${n}`, owner: { login: "o" }, html_url: `https://github.com/o/r${n}`, private: true });
  const gh = new GitHubProvider(async () => "ghs_x", fake((_m, p) => (p.startsWith("/installation/repositories") ? { repositories: [ghRepo(1), { ...ghRepo(2), archived: true }] } : undefined)), undefined, true);
  assert.deepEqual((await gh.listRepositories("", 100)).map((r) => r.fullName), ["o/r1"], "archived repositories skipped");
});

test("managed webhooks: created once, updated in place (idempotent by URL)", async () => {
  const url = "https://relaseal.example/api/webhooks/gitlab/c1";
  const ref = { owner: "acme", name: "agent" };

  // GitLab
  const glHooks: { id: number; url: string; token?: string }[] = [];
  const glCalls: Call[] = [];
  const gl = new GitLabProvider("https://gitlab.com", "t0ken-123", fake((m, p, b) => {
    if (m === "GET" && p.startsWith("/api/v4/projects/acme%2Fagent/hooks")) return glHooks;
    if (m === "POST" && p === "/api/v4/projects/acme%2Fagent/hooks") { const h = { id: 7, ...(b as { url: string }) }; glHooks.push(h); return h; }
    if (m === "PUT" && p === "/api/v4/projects/acme%2Fagent/hooks/7") return { id: 7 };
    if (m === "DELETE") return new Response(null, { status: 204 });
  }, glCalls));
  assert.deepEqual(await gl.ensureWebhook(ref, url, "s1"), { id: "7", created: true });
  const posted = JSON.parse(glCalls.find((c) => c.method === "POST")!.body!);
  assert.deepEqual([posted.token, posted.tag_push_events, posted.releases_events, posted.pipeline_events, posted.push_events], ["s1", true, true, true, false]);
  assert.deepEqual(await gl.ensureWebhook(ref, url, "s2"), { id: "7", created: false });
  assert.equal(JSON.parse(glCalls.find((c) => c.method === "PUT")!.body!).token, "s2", "rotated secret pushed");
  await gl.deleteWebhook(ref, "7");

  // Bitbucket Cloud
  const bbCalls: Call[] = [];
  const bb = new BitbucketProvider("ATCTT-token", fake((m, p) => {
    if (m === "GET" && p.includes("/hooks")) return { values: [] };
    if (m === "POST") return { uuid: "{h1}" };
  }, bbCalls));
  assert.deepEqual(await bb.ensureWebhook(ref, url, "s1"), { id: "{h1}", created: true });
  const bbBody = JSON.parse(bbCalls.at(-1)!.body!);
  assert.deepEqual([bbBody.secret, bbBody.events.includes("repo:push")], ["s1", true]);

  // Bitbucket Data Center
  const dc = new BitbucketDcProvider("https://bb.acme.com", "tok-1234", fake((m, p) => {
    if (m === "GET" && p.includes("/webhooks")) return { values: [{ id: 3, url }] };
    if (m === "PUT" && p.endsWith("/webhooks/3")) return { id: 3 };
  }));
  assert.deepEqual(await dc.ensureWebhook(ref, url, "s1"), { id: "3", created: false });

  // Gitea / Forgejo
  const gtCalls: Call[] = [];
  const gt = new GiteaProvider("https://codeberg.org", "gt-token-1", fake((m, p) => {
    if (m === "GET" && p.includes("/hooks")) return [];
    if (m === "POST") return { id: 11 };
  }, gtCalls));
  assert.deepEqual(await gt.ensureWebhook(ref, url, "s1"), { id: "11", created: true });
  assert.deepEqual(JSON.parse(gtCalls.at(-1)!.body!).events, ["create", "release", "status"]);

  // GitHub Enterprise
  const ghCalls: Call[] = [];
  const gh = new GitHubProvider(async () => "ghp_x", fake((m, p) => {
    if (m === "GET" && p.includes("/hooks")) return [{ id: 5, config: { url } }];
    if (m === "PATCH") return { id: 5 };
  }, ghCalls), "https://github.acme.com/api/v3");
  assert.deepEqual(await gh.ensureWebhook(ref, url, "s1"), { id: "5", created: false });
  assert.equal(ghCalls.at(-1)!.url, "https://github.acme.com/api/v3/repos/acme/agent/hooks/5");

  // Azure DevOps: git.push per repository + shared build.complete per project.
  const azCalls: Call[] = [];
  const az = new AzureDevOpsProvider("https://dev.azure.com/acme", "pat-12345", fake((m, p) => {
    if (m === "GET" && p.startsWith("/acme/acme/_apis/git/repositories/agent?")) return { id: "repo-guid", name: "agent", project: { id: "proj-guid", name: "acme" } };
    if (m === "GET" && p.startsWith("/acme/_apis/hooks/subscriptions?")) return { value: [{ id: "b1", eventType: "build.complete", publisherInputs: { projectId: "proj-guid" }, consumerInputs: { url } }] };
    if (m === "POST") return { id: "p1" };
    if (m === "PUT") return { id: "b1" };
  }, azCalls));
  assert.deepEqual(await az.ensureWebhook({ owner: "acme", name: "agent" }, url, "s1"), { id: "p1", created: true });
  const pushSub = JSON.parse(azCalls.find((c) => c.method === "POST")!.body!);
  assert.deepEqual([pushSub.eventType, pushSub.publisherInputs.repository, pushSub.consumerInputs.httpHeaders], ["git.push", "repo-guid", "X-Relaseal-Token:s1"]);
  assert.ok(azCalls.some((c) => c.method === "PUT" && c.url.includes("/_apis/hooks/subscriptions/b1")), "shared build subscription updated, not duplicated");
});

test("OAuth credentials are sent as Bearer on every provider (Azure PATs stay Basic)", async () => {
  const cred = { bearer: async () => "oauth-access-1" };
  const calls: Call[] = [];
  const handler = () => ({ value: [], values: [], id: 1, full_name: "a/b", path_with_namespace: "a/b" });
  await new AzureDevOpsProvider("https://dev.azure.com/acme", cred, fake(handler, calls)).listRepositories("", 10);
  await new GitLabProvider("https://gitlab.com", cred, fake(handler, calls)).getRepository({ owner: "a", name: "b" });
  await new GiteaProvider("https://codeberg.org", cred, fake(handler, calls)).getRepository({ owner: "a", name: "b" });
  await new BitbucketProvider(cred, fake(handler, calls)).listRepositories("", 10);
  assert.ok(calls.every((c) => c.auth === "Bearer oauth-access-1"), JSON.stringify(calls.map((c) => c.auth)));
  const pat: Call[] = [];
  await new AzureDevOpsProvider("https://dev.azure.com/acme", "pat-12345", fake(handler, pat)).listRepositories("", 10);
  assert.equal(pat[0].auth, `Basic ${Buffer.from(":pat-12345").toString("base64")}`);
});

const gitlabApp: OAuthApp = {
  provider: "gitlab",
  label: "GitLab",
  baseUrl: "https://gitlab.com",
  authorizeUrl: "https://gitlab.com/oauth/authorize",
  tokenUrl: "https://gitlab.com/oauth/token",
  clientId: "cid",
  clientSecret: "csecret",
  pkce: true,
  basicAuth: false,
  scope: (hooks) => (hooks ? "api read_user" : "read_api read_user"),
  hooksNote: "",
};

test("OAuth: authorize URL with PKCE and scopes; code exchange and refresh", async () => {
  const u = new URL(buildAuthorizeUrl(gitlabApp, { state: "st", redirectUri: "https://r.example/cb", challenge: "ch", hooks: false }));
  assert.deepEqual(
    Object.fromEntries(u.searchParams),
    { client_id: "cid", response_type: "code", redirect_uri: "https://r.example/cb", state: "st", scope: "read_api read_user", code_challenge: "ch", code_challenge_method: "S256" },
  );
  assert.equal(new URL(buildAuthorizeUrl(gitlabApp, { state: "st", redirectUri: "x:", challenge: "ch", hooks: true })).searchParams.get("scope"), "api read_user");

  const calls: Call[] = [];
  const tokenFetch = fake((m, p) => (m === "POST" && p === "/oauth/token" ? { access_token: "a1", refresh_token: "r1", expires_in: 7200, scope: "read_api" } : undefined), calls);
  const t = await exchangeCode(gitlabApp, "code-1", "https://r.example/cb", "verifier-1", tokenFetch);
  assert.equal(t.access, "a1");
  assert.equal(t.refresh, "r1");
  assert.ok(t.expiresAt! > Date.now() + 7000_000);
  const form = new URLSearchParams(calls[0].body!);
  assert.deepEqual([form.get("grant_type"), form.get("code"), form.get("code_verifier"), form.get("client_secret")], ["authorization_code", "code-1", "verifier-1", "csecret"]);

  // Bitbucket: client authentication with HTTP Basic, no secret in the body, no PKCE.
  const bbApp: OAuthApp = { ...gitlabApp, provider: "bitbucket", tokenUrl: "https://bitbucket.org/site/oauth2/access_token", pkce: false, basicAuth: true, scope: () => null };
  const bbCalls: Call[] = [];
  await refreshTokens(bbApp, "r1", "https://r.example/cb", fake(() => ({ access_token: "a2", expires_in: 3600 }), bbCalls));
  assert.equal(bbCalls[0].auth, `Basic ${Buffer.from("cid:csecret").toString("base64")}`);
  assert.equal(new URLSearchParams(bbCalls[0].body!).get("client_secret"), null);
  assert.equal(new URLSearchParams(bbCalls[0].body!).get("grant_type"), "refresh_token");

  // Revoked grant → non-retryable 401; provider outage → retryable.
  await assert.rejects(refreshTokens(gitlabApp, "old", "x", fake(() => new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }))), (e: unknown) => e instanceof ProviderError && e.status === 401 && !e.retryable && /invalid_grant/.test(e.message));
  await assert.rejects(refreshTokens(gitlabApp, "old", "x", fake(() => new Response("oops", { status: 503 }))), (e: unknown) => e instanceof ProviderError && e.retryable);
});

test("discovery filter: namespace prefixes", () => {
  const f = parseFilter(" acme/platform/ , Acme/Firmware\nother ");
  assert.deepEqual(f, ["acme/platform", "acme/firmware", "other"]);
  assert.ok(matchesFilter("acme/platform/agent", f));
  assert.ok(matchesFilter("ACME/firmware/x", f));
  assert.ok(matchesFilter("other/x", f));
  assert.ok(!matchesFilter("acme/platformx/agent", f), "prefix must end at a path boundary");
  assert.ok(!matchesFilter("acme/web", f));
  assert.ok(matchesFilter("anything/x", parseFilter("")), "no filter = everything");
});
