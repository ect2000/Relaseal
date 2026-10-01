import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { GitLabProvider } from "../../src/server/providers/gitlab";
import { BitbucketProvider } from "../../src/server/providers/bitbucket";
import { BitbucketDcProvider } from "../../src/server/providers/bitbucket-dc";
import { AzureDevOpsProvider } from "../../src/server/providers/azure-devops";
import { GiteaProvider } from "../../src/server/providers/gitea";
import { createProvider, githubApiBase, parseRepoRef, PROVIDERS } from "../../src/server/providers/registry";
import { parseWebhook, verifyWebhook } from "../../src/server/providers/webhooks";
import { isPublicAddress, validateBaseUrl } from "../../src/server/net/safe";
import { webUrl } from "../../src/server/providers/base";
import type { SourceProvider } from "../../src/server/providers/types";

const fx = (name: string) => JSON.parse(readFileSync(new URL(`../fixtures/providers/${name}.json`, import.meta.url), "utf8"));
const GL = fx("gitlab");
const BB = fx("bitbucket");
const GT = fx("gitea");

type Route = [RegExp, unknown];
interface Seen { url: string; auth: string | null }

/** Fake fetch: first matching route (pathname + search) answers; anything else is a 404. */
function fake(routes: Route[], seen: Seen[] = []) {
  return (async (input: string | URL | Request, init: RequestInit = {}) => {
    const u = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init.headers);
    seen.push({ url: u.toString(), auth: headers.get("authorization") });
    for (const [re, body] of routes) {
      if (!re.test(u.pathname + u.search)) continue;
      if (body instanceof Response) return body;
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;
}

/** Shape checks every provider must satisfy (same contract as the GitHub provider). */
async function contract(p: SourceProvider, ref: { owner: string; name: string }, tag: string) {
  const repo = await p.getRepository(ref);
  assert.ok(repo.externalId && repo.fullName && repo.htmlUrl.startsWith("https://"), "repository identity");
  const releases = await p.listReleases(ref, 5);
  assert.ok(releases.length > 0, "releases");
  for (const r of releases) assert.ok(r.tagName && r.provider === p.id && Array.isArray(r.assets));
  const commit = await p.getCommit(ref, tag);
  assert.ok(commit && /^[0-9a-f]{40}$/.test(commit.sha), "commit resolves");
  const runs = await p.listRunsForCommit(ref, commit!.sha);
  for (const b of runs) assert.ok(b.externalId && ["completed", "in_progress"].includes(b.status));
  const checks = await p.listChecksForCommit(ref, commit!.sha);
  for (const c of checks) assert.ok(c.name && ["completed", "in_progress"].includes(c.status));
  assert.deepEqual(await p.listRunsForCommit(ref, "not-a-sha"), []);
  return { repo, releases, commit: commit!, runs, checks };
}

test("GitLab: contract over real gitlab-runner payloads, nested groups, Bearer token", async () => {
  const sha = GL.commit.id;
  const seen: Seen[] = [];
  const jobs = [
    { id: 1, name: "sast", stage: "test", status: "success", web_url: "https://gitlab.com/j/1", finished_at: "2026-01-01T00:00:00Z" },
    { id: 2, name: "deploy", stage: "release", status: "running", web_url: "https://gitlab.com/j/2", finished_at: null },
  ];
  const p = new GitLabProvider("https://gitlab.com", "glpat-xyz", fake([
    [/^\/api\/v4\/projects\/gitlab-org%2Fgitlab-runner$/, GL.project],
    [/\/releases\?/, GL.releases],
    [/\/repository\/commits\//, GL.commit],
    [/\/pipelines\?sha=/, GL.pipelines],
    [/\/pipelines\/\d+\/jobs/, jobs],
  ], seen));
  const out = await contract(p, { owner: "gitlab-org", name: "gitlab-runner" }, GL.releases[0].tag_name);
  assert.equal(out.repo.fullName, "gitlab-org/gitlab-runner");
  assert.equal(out.repo.isPrivate, false);
  assert.equal(out.releases[0].tagName, "v19.4.1");
  assert.ok(out.releases[0].assets.length > 0 && out.releases[0].assets.every((a) => a.downloadUrl.startsWith("https://")));
  assert.equal(out.commit.sha, sha);
  assert.equal(out.runs[0].conclusion, "success");
  assert.ok(out.checks.some((c) => c.name === "test: sast" && c.conclusion === "success" && c.appName === "GitLab CI"));
  assert.ok(out.checks.some((c) => c.name === "release: deploy" && c.status === "in_progress"));
  assert.ok(seen.every((s) => s.auth === "Bearer glpat-xyz"));
  // Nested group paths are URL-encoded as one project id.
  const nested = new GitLabProvider("https://git.acme.com/gitlab/", null, fake([[/./, GL.project]], seen));
  await nested.getRepository({ owner: "a/b", name: "c" });
  assert.equal(seen.at(-1)!.url, "https://git.acme.com/gitlab/api/v4/projects/a%2Fb%2Fc");
  assert.equal(seen.at(-1)!.auth, null);
});

test("GitLab: projects without Releases fall back to tags", async () => {
  const p = new GitLabProvider("https://gitlab.com", "t0ken-123", fake([
    [/\/releases\?/, []],
    [/\/repository\/tags\?/, [{ name: "v1.0.0", message: "", commit: { id: "a".repeat(40), created_at: "2026-02-01T00:00:00Z" } }]],
    [/^\/api\/v4\/projects\/[^/]+$/, GL.project],
  ]));
  const [r] = await p.listReleases({ owner: "g", name: "p" }, 5);
  assert.equal(r.tagName, "v1.0.0");
  assert.equal(r.publishedAt?.toISOString(), "2026-02-01T00:00:00.000Z");
  assert.match(r.htmlUrl!, /\/-\/tags\/v1\.0\.0$/);
});

test("Bitbucket Cloud: contract over real atlascode payloads; tags are releases; Basic for email:token", async () => {
  const sha = BB.commit.hash;
  const pipelines = { ...BB.pipelines, values: BB.pipelines.values.map((v: Record<string, unknown>) => ({ ...v, target: { ...(v.target as object), commit: { hash: sha } } })) };
  const seen: Seen[] = [];
  const routes: Route[] = [
    [/^\/2\.0\/repositories\/atlassianlabs\/atlascode$/, BB.repo],
    [/\/refs\/tags\?/, BB.tags],
    [/\/refs\/tags\/[^/?]+$/, BB.tags.values[0]],
    [/\/commit\/[^/]+$/, BB.commit],
    [/\/pipelines\/\?target\.commit\.hash=/, pipelines],
    [/\/statuses\?/, BB.statuses],
  ];
  const p = new BitbucketProvider("me@acme.com:ATATT-secret", fake(routes, seen));
  const out = await contract(p, { owner: "atlassianlabs", name: "atlascode" }, "3.0.13");
  assert.equal(out.repo.externalId, BB.repo.uuid);
  assert.equal(out.repo.fullName, "atlassianlabs/atlascode");
  assert.deepEqual(out.releases.map((r) => r.tagName), ["3.0.13", "3.0.11"]);
  assert.equal(out.commit.sha, sha);
  assert.ok(out.runs.length === 2 && out.runs.every((r) => r.name.startsWith("Bitbucket Pipelines") && r.conclusion === "success"));
  assert.equal(out.checks[0].conclusion, "success");
  assert.equal(seen[0].auth, `Basic ${Buffer.from("me@acme.com:ATATT-secret").toString("base64")}`);
  // Repository access tokens are Bearer.
  const bearer: Seen[] = [];
  await new BitbucketProvider("ATCTT3xFfGN0-token", fake(routes, bearer)).getRepository({ owner: "atlassianlabs", name: "atlascode" });
  assert.equal(bearer[0].auth, "Bearer ATCTT3xFfGN0-token");
  // Downloads matching the tag version become release assets.
  const withDownloads = new BitbucketProvider(null, fake([[/\/downloads\?/, { values: [{ name: "atlascode-3.0.13.vsix", size: 10, links: { self: { href: "https://bitbucket.org/atlassianlabs/atlascode/downloads/atlascode-3.0.13.vsix" } } }, { name: "other-1.0.zip", size: 1, links: { self: { href: "https://bitbucket.org/x" } } }] }], ...routes]));
  const rel = await withDownloads.getReleaseByTag({ owner: "atlassianlabs", name: "atlascode" }, "3.0.13");
  assert.deepEqual(rel!.assets.map((a) => a.name), ["atlascode-3.0.13.vsix"]);
});

test("Gitea/Forgejo: contract over real Codeberg payloads; statuses grouped into Actions runs", async () => {
  const sha = GT.commit.sha;
  const seen: Seen[] = [];
  const p = new GiteaProvider("https://codeberg.org", "gitea-token-1", fake([
    [/^\/api\/v1\/repos\/forgejo\/forgejo$/, GT.repo],
    [/\/releases\?/, GT.releases],
    [/\/git\/commits\//, GT.commit],
    [/\/statuses\?/, GT.statuses],
  ], seen));
  const out = await contract(p, { owner: "forgejo", name: "forgejo" }, GT.releases[0].tag_name);
  assert.equal(out.repo.externalId, String(GT.repo.id));
  assert.equal(out.releases[0].assets[0].sizeBytes > 0, true);
  assert.equal(out.commit.sha, sha);
  // Latest status per context wins: the "pending" duplicates of security-check are older.
  const sec = out.checks.find((c) => c.name === "testing / security-check (push)")!;
  assert.equal(sec.conclusion, "success");
  assert.equal(sec.htmlUrl, "https://codeberg.org/forgejo/forgejo/actions/runs/198421/jobs/10");
  const run = out.runs.find((r) => r.externalId === "198421")!;
  assert.equal(run.name, "testing");
  assert.equal(run.conclusion, "success");
  assert.equal(run.htmlUrl, "https://codeberg.org/forgejo/forgejo/actions/runs/198421");
  assert.equal(out.runs.find((r) => r.externalId === "198562")!.conclusion, "skipped");
  assert.ok(seen.every((s) => s.auth === "token gitea-token-1"));
});

test("Bitbucket Data Center: documented REST shapes, tag resolution, build statuses", async () => {
  const sha = "b".repeat(40);
  const seen: Seen[] = [];
  const p = new BitbucketDcProvider("https://bitbucket.acme.com", "BBDC-token", fake([
    [/^\/rest\/api\/1\.0\/projects\/PLAT\/repos\/agent$/, { id: 42, slug: "agent", name: "agent", project: { key: "PLAT" }, public: false, links: { self: [{ href: "https://bitbucket.acme.com/projects/PLAT/repos/agent/browse" }] } }],
    [/\/branches\/default$/, { id: "refs/heads/main", displayId: "main" }],
    [/\/tags\?/, { values: [{ id: "refs/tags/v2.0.0", displayId: "v2.0.0", latestCommit: sha }], isLastPage: true }],
    [/\/tags\/v2\.0\.0$/, { id: "refs/tags/v2.0.0", displayId: "v2.0.0", latestCommit: sha }],
    [/\/commits\/b{40}$/, { id: sha, displayId: sha.slice(0, 11), message: "Release 2.0.0", author: { name: "ana", displayName: "Ana" }, authorTimestamp: 1767225600000 }],
    [/^\/rest\/build-status\/1\.0\/commits\//, { values: [{ state: "SUCCESSFUL", key: "PLAT-AGENT-123", name: "Bamboo build", url: "https://ci.acme.com/browse/PLAT-AGENT-123", dateAdded: 1767225700000 }, { state: "INPROGRESS", key: "sonar", name: "SonarQube", url: "https://sonar.acme.com" }] }],
  ], seen));
  const out = await contract(p, { owner: "PLAT", name: "agent" }, "v2.0.0");
  assert.equal(out.repo.fullName, "PLAT/agent");
  assert.equal(out.repo.defaultBranch, "main");
  assert.equal(out.repo.isPrivate, true);
  assert.equal(out.releases[0].publishedAt?.toISOString(), "2026-01-01T00:00:00.000Z");
  assert.equal(out.commit.htmlUrl, `https://bitbucket.acme.com/projects/PLAT/repos/agent/commits/${sha}`);
  assert.equal(out.runs[0].runNumber, 123);
  assert.equal(out.runs[0].conclusion, "success");
  assert.equal(out.checks[1].status, "in_progress");
  assert.ok(seen.every((s) => s.auth === "Bearer BBDC-token" && s.url.startsWith("https://bitbucket.acme.com/rest/")));
});

test("Azure DevOps: documented REST shapes, peeled tags, builds filtered by commit, statuses", async () => {
  const sha = "c".repeat(40);
  const seen: Seen[] = [];
  const repo = { id: "1b2c3d4e-0000-4000-8000-000000000001", name: "agent", defaultBranch: "refs/heads/main", webUrl: "https://dev.azure.com/acme/Platform/_git/agent", project: { name: "Platform", visibility: "private" } };
  const p = new AzureDevOpsProvider("https://dev.azure.com/acme", "azure-pat-123", fake([
    [/^\/acme\/Platform\/_apis\/git\/repositories\/agent\?/, repo],
    [/\/refs\?/, { value: [{ name: "refs/tags/v1.9.0", objectId: "d".repeat(40), peeledObjectId: sha }, { name: "refs/tags/v1.10.0", objectId: sha }], count: 2 }],
    [/\/commits\/c{40}\?/, { commitId: sha, comment: "Release", author: { name: "Ana", date: "2026-03-01T10:00:00Z" }, remoteUrl: `https://dev.azure.com/acme/Platform/_git/agent/commit/${sha}` }],
    [/\/commits\/c{40}\/statuses\?/, { value: [{ id: 7, state: "succeeded", context: { name: "scan", genre: "security" }, targetUrl: "https://x", creationDate: "2026-03-01T11:00:00Z" }, { id: 8, state: "notApplicable", context: { name: "lint" } }] }],
    [/\/_apis\/build\/builds\?/, { value: [{ id: 99, buildNumber: "20260301.1", status: "completed", result: "succeeded", sourceVersion: sha, definition: { name: "agent-ci" }, reason: "individualCI", startTime: "2026-03-01T10:01:00Z", finishTime: "2026-03-01T10:09:00Z", _links: { web: { href: "https://dev.azure.com/acme/Platform/_build/results?buildId=99" } } }, { id: 98, status: "completed", result: "failed", sourceVersion: "e".repeat(40) }] }],
  ], seen));
  const out = await contract(p, { owner: "Platform", name: "agent" }, "v1.9.0");
  assert.equal(out.repo.externalId, repo.id);
  assert.equal(out.repo.defaultBranch, "main");
  assert.deepEqual(out.releases.map((r) => r.tagName), ["v1.10.0", "v1.9.0"], "numeric-aware newest first");
  assert.equal(out.commit.sha, sha, "annotated tag peeled to its commit");
  assert.equal(out.runs.length, 1);
  assert.equal(out.runs[0].name, "agent-ci");
  assert.equal(out.checks[0].name, "security/scan");
  assert.equal(out.checks[1].conclusion, "skipped");
  assert.ok(seen.every((s) => s.auth === `Basic ${Buffer.from(":azure-pat-123").toString("base64")}` && s.url.includes("api-version=7.1")));
});

test("Downloads: credentials only on the provider origin; cross-origin API requests refused", async () => {
  const seen: Seen[] = [];
  const p = new GiteaProvider("https://git.acme.com", "secret-token", fake([
    [/^\/attachments\/1$/, new Response(null, { status: 302, headers: { location: "https://storage.example.net/blob?sig=1" } })],
    [/^\/blob/, new Response("hello", { status: 200 })],
    [/^\/api\/v1\/repos\/a\/b$/, { ...GT.repo, full_name: "a/b" }],
  ], seen));
  const bytes = await p.downloadAsset({ owner: "a", name: "b" }, { externalId: "1", name: "x", contentType: null, sizeBytes: 5, downloadUrl: "https://git.acme.com/attachments/1", sha256: null }, 100);
  assert.equal(new TextDecoder().decode(bytes), "hello");
  assert.equal(seen[0].auth, "token secret-token");
  assert.equal(seen[1].auth, null, "no token sent to the storage host");
  await assert.rejects(() => p.downloadAsset({ owner: "a", name: "b" }, { externalId: "2", name: "y", contentType: null, sizeBytes: 500, downloadUrl: "https://git.acme.com/x", sha256: null }, 100), /larger/);
  await assert.rejects(() => p.downloadAsset({ owner: "a", name: "b" }, { externalId: "3", name: "z", contentType: null, sizeBytes: 1, downloadUrl: "http://evil.example/x", sha256: null }, 100), /https/);
});

test("GitHub Enterprise Server: API base and token connection", async () => {
  assert.equal(githubApiBase("https://github.com"), "https://api.github.com");
  assert.equal(githubApiBase("https://github.acme.com"), "https://github.acme.com/api/v3");
  const seen: Seen[] = [];
  const p = createProvider("github", "https://github.acme.com", "ghp_x1234567", fake([[/^\/api\/v3\/user$/, { login: "ana" }]], seen));
  assert.deepEqual(await p.verify!(), { account: "ana" });
  assert.equal(seen[0].url, "https://github.acme.com/api/v3/user");
  assert.equal(seen[0].auth, "Bearer ghp_x1234567");
});

test("Repository input parsing per provider (URLs must be on the connection's host)", () => {
  const cases: [Parameters<typeof parseRepoRef>, ReturnType<typeof parseRepoRef>][] = [
    [["gitlab", "https://gitlab.com/gitlab-org/ci/gitlab-runner/-/tags", "https://gitlab.com"], { owner: "gitlab-org/ci", name: "gitlab-runner" }],
    [["gitlab", "group/project.git", "https://gitlab.com"], { owner: "group", name: "project" }],
    [["gitlab", "https://gitlab.acme.com/gl/team/app", "https://gitlab.acme.com/gl"], { owner: "team", name: "app" }],
    [["gitlab", "https://evil.example/team/app", "https://gitlab.com"], null],
    [["bitbucket", "https://bitbucket.org/atlassianlabs/atlascode/src/main/", "https://bitbucket.org"], { owner: "atlassianlabs", name: "atlascode" }],
    [["bitbucket_dc", "https://bb.acme.com/projects/PLAT/repos/agent/browse", "https://bb.acme.com"], { owner: "PLAT", name: "agent" }],
    [["bitbucket_dc", "https://bb.acme.com/scm/plat/agent.git", "https://bb.acme.com"], { owner: "PLAT", name: "agent" }],
    [["bitbucket_dc", "https://bb.acme.com/users/ana/repos/tools", "https://bb.acme.com"], { owner: "~ana", name: "tools" }],
    [["azure_devops", "https://dev.azure.com/acme/My%20Project/_git/agent", "https://dev.azure.com/acme"], { owner: "My Project", name: "agent" }],
    [["azure_devops", "Platform/agent", "https://dev.azure.com/acme"], { owner: "Platform", name: "agent" }],
    [["gitea", "https://codeberg.org/forgejo/forgejo", "https://codeberg.org"], { owner: "forgejo", name: "forgejo" }],
    [["gitea", "../etc/passwd", "https://codeberg.org"], null],
    [["gitea", "git@codeberg.org:a/b", "https://codeberg.org"], null],
    [["github", "only-one-part", "https://github.acme.com"], null],
  ];
  for (const [args, expected] of cases) assert.deepEqual(parseRepoRef(...args), expected, args[1]);
  assert.deepEqual(PROVIDERS.map((p) => p.id).sort(), ["azure_devops", "bitbucket", "bitbucket_dc", "gitea", "github", "gitlab"]);
});

const hmac = (secret: string, body: string) => createHmac("sha256", secret).update(body).digest("hex");

test("Webhooks: verification per provider", () => {
  const body = JSON.stringify({ x: 1 });
  const S = "s3cret-value";
  assert.ok(verifyWebhook("gitlab", S, new Headers({ "x-gitlab-token": S }), body));
  assert.ok(!verifyWebhook("gitlab", S, new Headers({ "x-gitlab-token": "nope" }), body));
  assert.ok(verifyWebhook("bitbucket", S, new Headers({ "x-hub-signature": `sha256=${hmac(S, body)}` }), body));
  assert.ok(!verifyWebhook("bitbucket", S, new Headers({ "x-hub-signature": `sha256=${hmac("other", body)}` }), body));
  assert.ok(verifyWebhook("bitbucket_dc", S, new Headers({ "x-hub-signature": `sha256=${hmac(S, body)}` }), body));
  assert.ok(verifyWebhook("gitea", S, new Headers({ "x-forgejo-signature": hmac(S, body) }), body));
  assert.ok(verifyWebhook("gitea", S, new Headers({ "x-gitea-signature": hmac(S, body) }), body));
  assert.ok(!verifyWebhook("gitea", S, new Headers({}), body));
  assert.ok(verifyWebhook("github", S, new Headers({ "x-hub-signature-256": `sha256=${hmac(S, body)}` }), body));
  assert.ok(verifyWebhook("azure_devops", S, new Headers({ "x-relaseal-token": S }), body));
  assert.ok(verifyWebhook("azure_devops", S, new Headers({ authorization: `Basic ${Buffer.from(`relaseal:${S}`).toString("base64")}` }), body));
  assert.ok(!verifyWebhook("azure_devops", S, new Headers({}), body));
});

test("Webhooks: tag/release and CI events normalised; deletions ignored", () => {
  const sha = "f".repeat(40);
  const H = (h: Record<string, string>) => new Headers(h);
  const gl = parseWebhook("gitlab", H({ "x-gitlab-event-uuid": "u1" }), JSON.stringify({ object_kind: "tag_push", ref: "refs/tags/v1.2.0", after: sha, project_id: 278964 }))!;
  assert.deepEqual(gl.actions, [{ kind: "release", repo: "278964", tag: "v1.2.0" }]);
  assert.equal(gl.deliveryId, "u1");
  assert.equal(parseWebhook("gitlab", H({}), JSON.stringify({ object_kind: "tag_push", ref: "refs/tags/v1", after: "0".repeat(40), project_id: 1 }))!.actions.length, 0);
  assert.deepEqual(parseWebhook("gitlab", H({}), JSON.stringify({ object_kind: "pipeline", object_attributes: { status: "success", sha }, project: { id: 5 } }))!.actions, [{ kind: "ci", repo: "5", sha }]);
  assert.equal(parseWebhook("gitlab", H({}), JSON.stringify({ object_kind: "pipeline", object_attributes: { status: "running", sha }, project: { id: 5 } }))!.actions.length, 0);

  const bb = parseWebhook("bitbucket", H({ "x-event-key": "repo:push", "x-request-uuid": "r1" }), JSON.stringify({ repository: { uuid: "{abc}" }, push: { changes: [{ new: { type: "tag", name: "3.1.0", target: { hash: sha } } }, { new: { type: "branch", name: "main" } }, { new: null }] } }))!;
  assert.deepEqual(bb.actions, [{ kind: "release", repo: "{abc}", tag: "3.1.0" }]);
  assert.deepEqual(parseWebhook("bitbucket", H({ "x-event-key": "repo:commit_status_updated" }), JSON.stringify({ repository: { uuid: "{abc}" }, commit_status: { state: "SUCCESSFUL", commit: { hash: sha } } }))!.actions, [{ kind: "ci", repo: "{abc}", sha }]);
  assert.ok(parseWebhook("bitbucket", H({ "x-event-key": "diagnostics:ping" }), "{}")!.ping);

  const dc = parseWebhook("bitbucket_dc", H({ "x-event-key": "repo:refs_changed", "x-request-id": "d1" }), JSON.stringify({ repository: { id: 42 }, changes: [{ ref: { type: "TAG", displayId: "v2.0.0" }, type: "ADD", toHash: sha }, { ref: { type: "TAG", displayId: "old" }, type: "DELETE" }] }))!;
  assert.deepEqual(dc.actions, [{ kind: "release", repo: "42", tag: "v2.0.0" }]);

  const gt = parseWebhook("gitea", H({ "x-forgejo-event": "release", "x-forgejo-delivery": "g1" }), JSON.stringify({ action: "published", repository: { id: 73144 }, release: { id: 9, tag_name: "v16.0.5", name: "v16.0.5", draft: false, prerelease: false, html_url: "https://codeberg.org/x" } }))!;
  assert.equal(gt.actions[0].kind === "release" && gt.actions[0].tag, "v16.0.5");
  assert.equal(parseWebhook("gitea", H({ "x-gitea-event": "release" }), JSON.stringify({ action: "published", repository: { id: 1 }, release: { tag_name: "v1", draft: true } }))!.actions.length, 0);
  assert.deepEqual(parseWebhook("gitea", H({ "x-gitea-event": "status" }), JSON.stringify({ repository: { id: 1 }, sha, state: "success" }))!.actions, [{ kind: "ci", repo: "1", sha }]);

  const az = parseWebhook("azure_devops", H({}), JSON.stringify({ id: "evt-1", eventType: "git.push", resource: { repository: { id: "guid-1" }, refUpdates: [{ name: "refs/tags/v1.9.0", newObjectId: sha }, { name: "refs/tags/gone", newObjectId: "0".repeat(40) }, { name: "refs/heads/main", newObjectId: sha }] } }))!;
  assert.deepEqual(az.actions, [{ kind: "release", repo: "guid-1", tag: "v1.9.0" }]);
  assert.equal(az.deliveryId, "evt-1");
  assert.deepEqual(parseWebhook("azure_devops", H({}), JSON.stringify({ id: "evt-2", eventType: "build.complete", resource: { repository: { id: "guid-1" }, sourceVersion: sha } }))!.actions, [{ kind: "ci", repo: "guid-1", sha }]);

  assert.equal(parseWebhook("github", H({ "x-github-event": "create", "x-github-delivery": "gh1" }), JSON.stringify({ ref_type: "tag", ref: "v9", repository: { id: 7 } }))!.actions[0].kind, "release");
  assert.equal(parseWebhook("gitlab", H({}), "not json"), null);
  // Body hash is the delivery id when the provider sends none.
  assert.match(parseWebhook("gitlab", H({}), "{}")!.deliveryId, /^[0-9a-f]{64}$/);
});

test("SSRF guards: private ranges and base URL validation", () => {
  for (const a of ["10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "0.0.0.0"]) assert.equal(isPublicAddress(a), false, a);
  for (const a of ["8.8.8.8", "140.82.112.3", "2606:4700::1111"]) assert.equal(isPublicAddress(a), true, a);
  assert.equal(validateBaseUrl("https://gitlab.acme.com/", false).toString(), "https://gitlab.acme.com/");
  for (const bad of ["http://gitlab.acme.com", "https://user:pw@gitlab.acme.com", "https://gitlab.acme.com/?x=1", "https://10.0.0.5", "https://localhost", "https://git.internal", "ftp://x", "not a url"])
    assert.throws(() => validateBaseUrl(bad, false), Error, bad);
  // Self-hosted installs that opt in may use private hosts and plain http.
  assert.equal(validateBaseUrl("http://10.0.0.5:7990", true).host, "10.0.0.5:7990");
});

test("Provider-reported links: only absolute http(s) URLs are kept", () => {
  assert.equal(webUrl("https://ci.acme.com/build/1"), "https://ci.acme.com/build/1");
  assert.equal(webUrl("http://jenkins.local:8080/job/x"), "http://jenkins.local:8080/job/x");
  for (const bad of ["javascript:alert(1)", "JaVaScRiPt:alert(1)", "data:text/html,<script>", "/relative/path", "vbscript:x", "", null, undefined, "https://x/" + "a".repeat(3000)])
    assert.equal(webUrl(bad), null, String(bad).slice(0, 30));
});
