// Live smoke test of the repository connectors against public repositories, through the
// same SSRF-safe HTTP client production uses. Usage: npx tsx scripts/smoke-providers.ts
// Optional tokens: GITLAB_TOKEN, BITBUCKET_TOKEN, GITEA_TOKEN (raise rate limits only).
import { createProvider } from "../src/server/providers/registry";
import { createSafeFetch } from "../src/server/net/safe";
import type { ProviderId } from "../src/server/providers/types";

const targets: { provider: ProviderId; base: string; owner: string; name: string; token?: string }[] = [
  { provider: "gitlab", base: "https://gitlab.com", owner: "gitlab-org", name: "gitlab-runner", token: process.env.GITLAB_TOKEN },
  { provider: "bitbucket", base: "https://bitbucket.org", owner: "atlassianlabs", name: "atlascode", token: process.env.BITBUCKET_TOKEN },
  { provider: "gitea", base: "https://codeberg.org", owner: "forgejo", name: "forgejo", token: process.env.GITEA_TOKEN },
];

async function main() {
  const fetchImpl = createSafeFetch({ allowPrivate: false });
  let failed = 0;
  for (const t of targets) {
    const label = `${t.provider} ${t.owner}/${t.name}`;
    try {
      const p = createProvider(t.provider, t.base, t.token ?? null, fetchImpl);
      const ref = { owner: t.owner, name: t.name };
      const repo = await p.getRepository(ref);
      const releases = await p.listReleases(ref, 3);
      const tag = releases[0]?.tagName;
      if (!tag) throw new Error("no releases");
      const rel = await p.getReleaseByTag(ref, tag);
      const commit = await p.getCommit(ref, tag);
      if (!commit) throw new Error(`tag ${tag} did not resolve`);
      const [runs, checks] = await Promise.all([p.listRunsForCommit(ref, commit.sha), p.listChecksForCommit(ref, commit.sha)]);
      const prev = releases[1]?.tagName;
      // Compare can be slow on the server across release branches; report, don't fail.
      const cmp = prev ? await p.compare(ref, prev, tag).catch((e: Error) => ({ totalCommits: `n/a (${e.message})` })) : null;
      console.log(
        `✔ ${label}: id=${repo.externalId} default=${repo.defaultBranch} releases=[${releases.map((r) => r.tagName).join(", ")}] ` +
          `${tag}→${commit.sha.slice(0, 10)} assets=${rel?.assets.length ?? 0} runs=${runs.length} checks=${checks.length}` +
          (cmp ? ` compare ${prev}..${tag}=${cmp.totalCommits} commits` : ""),
      );
    } catch (e) {
      failed++;
      console.error(`✘ ${label}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  process.exit(failed ? 1 : 0);
}
main();
