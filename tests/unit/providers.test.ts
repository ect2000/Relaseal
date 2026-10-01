import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, createVerify } from "node:crypto";
import { detectAndParse, SbomError } from "../../src/server/providers/sbom/parse";
import { GitHubProvider, parseRepoInput } from "../../src/server/providers/github/provider";
import { appJwt, verifyWebhookSignature } from "../../src/server/providers/github/app";
import { normalizeOsv, osvQuery } from "../../src/server/providers/osv";
import { _redactForTest } from "../../src/server/log";
import type { SourceProvider } from "../../src/server/providers/types";

const cdx = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  metadata: { tools: { components: [{ name: "syft", version: "1.0" }] }, component: { name: "agent", version: "3.8.12" } },
  components: [
    {
      name: "lodash",
      version: "4.17.20",
      purl: "pkg:npm/lodash@4.17.20",
      licenses: [{ license: { id: "MIT" } }],
      hashes: [{ alg: "SHA-256", content: "AB".repeat(32) }],
      components: [{ name: "nested", version: "1.0.0", purl: "pkg:npm/nested@1.0.0" }],
    },
    { name: "openssl", version: "3.0.0", licenses: [{ expression: "Apache-2.0" }] },
    { version: "no-name" },
  ],
};

test("CycloneDX: nested components, licenses, hashes, tool, warnings", () => {
  const s = detectAndParse(JSON.stringify(cdx));
  assert.equal(s.format, "cyclonedx");
  assert.equal(s.specVersion, "1.6");
  assert.equal(s.tool, "syft 1.0");
  assert.deepEqual(s.subject, { name: "agent", version: "3.8.12" });
  assert.deepEqual(s.components.map((c) => c.name), ["lodash", "nested", "openssl"]);
  assert.deepEqual(s.components[0].licenses, ["MIT"]);
  assert.equal(s.components[0].hashes.sha256, "ab".repeat(32));
  assert.equal(s.components[0].identity, "npm:lodash");
  assert.equal(s.components[2].identity, "unknown:openssl");
  assert.deepEqual(s.components[2].licenses, ["Apache-2.0"]);
  assert.match(s.warnings.join(" "), /without a name/);
});

test("SPDX 2.3: packages, purl, described root skipped, NOASSERTION ignored", () => {
  const spdx = {
    spdxVersion: "SPDX-2.3",
    documentNamespace: "https://example.com/spdx/1",
    creationInfo: { creators: ["Tool: protobom-v0.0.1"] },
    documentDescribes: ["SPDXRef-root"],
    packages: [
      { SPDXID: "SPDXRef-root", name: "my-app", versionInfo: "1.0.0" },
      {
        SPDXID: "SPDXRef-p1",
        name: "requests",
        versionInfo: "2.31.0",
        licenseConcluded: "NOASSERTION",
        licenseDeclared: "Apache-2.0",
        supplier: "Organization: PSF",
        externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:pypi/requests@2.31.0" }],
      },
    ],
  };
  const s = detectAndParse(JSON.stringify(spdx));
  assert.equal(s.format, "spdx");
  assert.equal(s.tool, "protobom-v0.0.1");
  assert.deepEqual(s.subject, { name: "my-app", version: "1.0.0" });
  assert.equal(s.components.length, 1);
  assert.deepEqual(s.components[0].licenses, ["Apache-2.0"]);
  assert.equal(s.components[0].supplier, "PSF");
  assert.equal(s.components[0].ecosystem, "pypi");
});

test("SBOM parser rejects garbage, unknown formats and abusive nesting", () => {
  assert.throws(() => detectAndParse("{nope"), SbomError);
  assert.throws(() => detectAndParse("[]"), SbomError);
  assert.throws(() => detectAndParse('{"hello":1}'), /Unrecognised/);
  let deep: Record<string, unknown> = { name: "leaf", version: "1" };
  for (let i = 0; i < 40; i++) deep = { name: `n${i}`, version: "1", components: [deep] };
  assert.throws(() => detectAndParse(JSON.stringify({ bomFormat: "CycloneDX", components: [deep] })), /too deep/);
});

test("GitHub repo input parsing rejects path tricks", () => {
  assert.deepEqual(parseRepoInput("https://github.com/cli/cli"), { owner: "cli", name: "cli" });
  assert.deepEqual(parseRepoInput("git@github.com:org/repo.git"), { owner: "org", name: "repo" });
  assert.deepEqual(parseRepoInput("org/repo"), { owner: "org", name: "repo" });
  assert.equal(parseRepoInput("https://evil.com/org/repo"), null);
  assert.equal(parseRepoInput("org/.."), null);
  assert.equal(parseRepoInput("../../etc/passwd"), null);
});

function fakeFetch(routes: Record<string, unknown>, seen: string[] = []): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    seen.push(url);
    const path = url.replace("https://api.github.com", "");
    const key = Object.keys(routes).find((k) => path.startsWith(k));
    if (!key) return new Response("{}", { status: 404 });
    return new Response(JSON.stringify(routes[key]), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
}

// Provider contract: every SourceProvider must return the normalized shapes below.
async function contract(provider: SourceProvider) {
  const repo = await provider.getRepository({ owner: "acme", name: "agent" });
  assert.deepEqual(Object.keys(repo).sort(), ["defaultBranch", "externalId", "fullName", "htmlUrl", "isPrivate", "name", "owner", "provider"]);
  assert.equal(typeof repo.externalId, "string");
  const releases = await provider.listReleases({ owner: "acme", name: "agent" }, 10);
  assert.ok(releases.length >= 1);
  for (const r of releases) {
    assert.equal(typeof r.tagName, "string");
    assert.ok(r.publishedAt === null || r.publishedAt instanceof Date);
    for (const a of r.assets) assert.ok(a.sha256 === null || /^[0-9a-f]{64}$/.test(a.sha256));
  }
  const commit = await provider.getCommit({ owner: "acme", name: "agent" }, releases[0].tagName);
  assert.match(commit!.sha, /^[0-9a-f]{40}$/);
  const runs = await provider.listRunsForCommit({ owner: "acme", name: "agent" }, commit!.sha);
  for (const run of runs) assert.equal(typeof run.status, "string");
  const checks = await provider.listChecksForCommit({ owner: "acme", name: "agent" }, commit!.sha);
  for (const c of checks) assert.equal(typeof c.name, "string");
}

test("GitHub provider satisfies the SourceProvider contract", async () => {
  const sha = "f83ac21".padEnd(40, "0");
  const seen: string[] = [];
  const provider = new GitHubProvider(
    async () => null,
    fakeFetch(
      {
        "/repos/acme/agent/releases": [
          {
            id: 1,
            tag_name: "v3.8.12",
            name: "3.8.12",
            draft: false,
            prerelease: false,
            published_at: "2026-09-21T10:00:00Z",
            html_url: "https://github.com/acme/agent/releases/tag/v3.8.12",
            body: "notes",
            assets: [{ id: 7, name: "agent.tar.gz", size: 10, digest: "sha256:" + "A".repeat(64), browser_download_url: "https://github.com/x" }],
          },
          { id: 2, tag_name: "draft", draft: true, assets: [] },
        ],
        "/repos/acme/agent/commits/v3.8.12": { sha, html_url: "x", commit: { message: "release", author: { name: "a", date: "2026-09-20T00:00:00Z" } } },
        "/repos/acme/agent/actions/runs": { workflow_runs: [{ id: 4821, name: "build", status: "completed", conclusion: "success", head_sha: sha, run_number: 4821 }] },
        [`/repos/acme/agent/commits/${sha}/check-runs`]: { check_runs: [{ id: 1, name: "CodeQL", status: "completed", conclusion: "success", app: { name: "GitHub Code Scanning" } }] },
        "/repos/acme/agent": { id: 99, name: "agent", full_name: "acme/agent", owner: { login: "acme" }, default_branch: "main", html_url: "https://github.com/acme/agent", private: false },
      },
      seen,
    ),
  );
  await contract(provider);
  const releases = await provider.listReleases({ owner: "acme", name: "agent" }, 10);
  assert.equal(releases.length, 1, "drafts are excluded");
  assert.equal(releases[0].assets[0].sha256, "a".repeat(64));
  assert.ok(seen.every((u) => u.startsWith("https://api.github.com/")));
});

test("webhook signature verification is exact", () => {
  const body = '{"action":"published"}';
  const sig = "sha256=" + createHmac("sha256", "s3cret-s3cret-s3cret").update(body).digest("hex");
  assert.equal(verifyWebhookSignature("s3cret-s3cret-s3cret", body, sig), true);
  assert.equal(verifyWebhookSignature("s3cret-s3cret-s3cret", body + " ", sig), false);
  assert.equal(verifyWebhookSignature("s3cret-s3cret-s3cret", body, null), false);
  assert.equal(verifyWebhookSignature("s3cret-s3cret-s3cret", body, "sha256=00"), false);
});

test("GitHub App JWT is RS256-signed with bounded lifetime", () => {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const jwt = appJwt("12345", pem, 1_000_000);
  const [h, p, sig] = jwt.split(".");
  const payload = JSON.parse(Buffer.from(p, "base64url").toString());
  assert.deepEqual(payload, { iat: 999_940, exp: 1_000_540, iss: "12345" });
  const v = createVerify("RSA-SHA256");
  v.update(`${h}.${p}`);
  assert.equal(v.verify(publicKey, Buffer.from(sig, "base64url")), true);
});

test("OSV normalization: severity, fixed versions, query building", () => {
  const r = normalizeOsv({
    id: "GHSA-xxxx",
    aliases: ["CVE-2021-23337"],
    summary: "Command injection in lodash",
    database_specific: { severity: "MODERATE" },
    affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
    references: [{ url: "https://nvd.nist.gov/x" }, { url: "javascript:alert(1)" }],
  });
  assert.equal(r.severity, "MEDIUM");
  assert.deepEqual(r.fixedVersions, ["4.17.21"]);
  assert.deepEqual(r.referenceUrls, ["https://nvd.nist.gov/x"]);
  assert.deepEqual(osvQuery({ purl: "pkg:npm/lodash@4.17.20?foo=bar", ecosystem: "npm", name: "lodash", version: "4.17.20" }), {
    package: { purl: "pkg:npm/lodash@4.17.20" },
  });
  assert.deepEqual(osvQuery({ purl: null, ecosystem: "pypi", name: "requests", version: "2.0" }), {
    package: { name: "requests", ecosystem: "PyPI" },
    version: "2.0",
  });
  assert.equal(osvQuery({ purl: null, ecosystem: "unknown", name: "x", version: "1" }), null);
  assert.equal(osvQuery({ purl: "pkg:npm/x", ecosystem: "npm", name: "x", version: "" }), null);
});

test("logger redacts sensitive keys recursively", () => {
  const out = _redactForTest({ token: "abc", nested: { Authorization: "Bearer x", ok: 1 }, list: [{ password: "p" }] }) as Record<string, unknown>;
  assert.equal(out.token, "[redacted]");
  assert.deepEqual(out.nested, { Authorization: "[redacted]", ok: 1 });
  assert.deepEqual(out.list, [{ password: "[redacted]" }]);
});

test("OSV alias groups collapse into one finding", async () => {
  const { collapseAliases } = await import("../../src/server/providers/osv");
  const base = { summary: null, cvssVector: null, publishedAt: null, modifiedAt: null, referenceUrls: [] };
  const out = collapseAliases([
    { ...base, id: "GHSA-r5fr-rjxr-66jc", aliases: ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], severity: "MEDIUM", fixedVersions: ["4.17.21"] },
    { ...base, id: "GHSA-35jh-r3h4-6jhm", aliases: ["CVE-2021-23337"], severity: "HIGH", fixedVersions: ["4.17.21"] },
    { ...base, id: "GHSA-29mw-wpgm-hmr9", aliases: ["CVE-2020-28500"], severity: "MEDIUM", fixedVersions: [] },
  ]);
  assert.deepEqual(out.map((r) => r.id), ["GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"]);
  assert.equal(out[1].severity, "HIGH");
  assert.deepEqual(out[1].aliases, ["CVE-2021-23337", "GHSA-r5fr-rjxr-66jc"]);
});

test("transport failures become retryable provider errors", async () => {
  const { ProviderError } = await import("../../src/server/providers/types");
  const down = (async () => {
    throw new TypeError("fetch failed");
  }) as unknown as typeof fetch;
  const gh = new GitHubProvider(async () => null, down);
  await assert.rejects(gh.getRepository({ owner: "a", name: "b" }), (e: unknown) => e instanceof ProviderError && e.retryable && /could not be reached/.test(e.message));
});
