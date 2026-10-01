// Bitbucket Cloud. Auth: workspace/project/repository access token (Bearer) with
// repository:read and pipeline:read, or an Atlassian API token as "email:token" (Basic).
// Bitbucket has no release objects: tags are releases, repository Downloads are assets.
import { HttpProvider, arr, authFrom, ciState, date, enc, num, obj, str } from "./base";
import type { Fetch } from "./github/provider";
import type {
  Comparison,
  Credential,
  NormalizedAsset,
  NormalizedBuild,
  NormalizedCheck,
  NormalizedCommit,
  NormalizedRelease,
  NormalizedRepository,
  RepoRef,
  SourceProvider,
} from "./types";

type J = Record<string, unknown>;

/** Access tokens are Bearer; "email:api_token" or "user:password" pairs are Basic. */
export function bitbucketScheme(token: string) {
  return token.includes(":") ? `Basic ${Buffer.from(token).toString("base64")}` : `Bearer ${token}`;
}

export const BITBUCKET_HOOK_EVENTS = ["repo:push", "repo:commit_status_created", "repo:commit_status_updated"];

export function normalizeBitbucketRepo(r: J): NormalizedRepository {
  const full = str(r.full_name) ?? "";
  const [owner, name] = full.split("/");
  return {
    provider: "bitbucket",
    externalId: str(r.uuid) ?? "",
    owner: owner ?? "",
    name: name ?? str(r.slug) ?? "",
    fullName: full,
    defaultBranch: str(obj(r.mainbranch).name),
    htmlUrl: str(obj(obj(r.links).html).href) ?? "",
    isPrivate: r.is_private === true,
  };
}

export function normalizeBitbucketCommit(c: J): NormalizedCommit {
  const raw = str(obj(c.author).raw);
  return {
    sha: str(c.hash) ?? "",
    message: (str(c.message) ?? "").slice(0, 2000),
    authorName: str(obj(obj(c.author).user).display_name) ?? (raw ? raw.replace(/\s*<.*>$/, "") : null),
    authoredAt: date(c.date),
    htmlUrl: str(obj(obj(c.links).html).href),
  };
}

export class BitbucketProvider extends HttpProvider implements SourceProvider {
  readonly id = "bitbucket" as const;
  constructor(cred: Credential, fetchImpl: Fetch, apiBase = "https://api.bitbucket.org/2.0") {
    super(apiBase, authFrom(cred, bitbucketScheme), fetchImpl, "Bitbucket");
  }

  private repo(ref: RepoRef) {
    return `/repositories/${enc(ref.owner)}/${enc(ref.name)}`;
  }

  async verify() {
    const res = await this.request("/user", { allow404: true }).catch(() => null);
    if (res && res.ok) {
      const u = (await res.json()) as J;
      return { account: str(u.username) ?? str(u.display_name) };
    }
    // Access tokens are bot identities without /user; prove access by listing repositories.
    const list = await this.json("/repositories?role=member&pagelen=1");
    const first = arr(list.values)[0];
    return { account: first ? (str(first.full_name) ?? "").split("/")[0] : null };
  }

  async listRepositories(query: string, limit: number) {
    const q = new URLSearchParams({ role: "member", pagelen: String(Math.min(limit, 100)), sort: "-updated_on" });
    if (query) q.set("q", `name ~ "${query.replace(/["\\]/g, "")}"`);
    const out: NormalizedRepository[] = [];
    let next: string | null = `/repositories?${q}`;
    for (let i = 0; next && out.length < limit && i < 50; i++) {
      const body: J = await this.json(next);
      out.push(...arr(body.values).map(normalizeBitbucketRepo));
      next = str(body.next); // absolute URL on the API origin; request() enforces that
    }
    return out.slice(0, limit);
  }

  /** Repository webhook (needs Webhooks: Read and write). */
  async ensureWebhook(ref: RepoRef, url: string, secret: string) {
    const body = { description: "Relaseal release evidence", url, active: true, secret, events: BITBUCKET_HOOK_EVENTS };
    const hooks = arr((await this.json(`${this.repo(ref)}/hooks?pagelen=100`)).values);
    const existing = hooks.find((h) => h.url === url);
    if (existing) {
      await this.send("PUT", `${this.repo(ref)}/hooks/${enc(String(existing.uuid))}`, body);
      return { id: String(existing.uuid), created: false };
    }
    const h = await this.send("POST", `${this.repo(ref)}/hooks`, body);
    return { id: String(h?.uuid), created: true };
  }

  async deleteWebhook(ref: RepoRef, id: string) {
    await this.send("DELETE", `${this.repo(ref)}/hooks/${enc(id)}`, undefined, { allow404: true });
  }

  async getRepository(ref: RepoRef) {
    return normalizeBitbucketRepo(await this.json(this.repo(ref)));
  }

  private async downloads(ref: RepoRef): Promise<J[]> {
    const res = await this.request(`${this.repo(ref)}/downloads?pagelen=100`, { allow404: true });
    if (!res.ok) return [];
    return arr(((await res.json()) as J).values);
  }

  /** Downloads whose file name contains the tag's version are attributed to that release. */
  private assetsFor(tag: string, downloads: J[]): NormalizedAsset[] {
    const v = tag.replace(/^v/i, "");
    if (v.length < 2) return [];
    return downloads
      .filter((d) => (str(d.name) ?? "").includes(v))
      .map((d) => ({
        externalId: str(d.name) ?? "",
        name: str(d.name) ?? "download",
        contentType: null,
        sizeBytes: num(d.size) ?? 0,
        downloadUrl: str(obj(obj(d.links).self).href) ?? "",
        sha256: null,
      }));
  }

  private tagToRelease(t: J, html: string, downloads: J[]): NormalizedRelease {
    const name = str(t.name) ?? "";
    return {
      provider: "bitbucket",
      externalId: name,
      tagName: name,
      name,
      publishedAt: date(t.date) ?? date(obj(t.target).date),
      isPrerelease: /-(alpha|beta|rc|pre)/i.test(name),
      isDraft: false,
      htmlUrl: `${html}/src/${enc(name)}`,
      notes: str(t.message) ?? "",
      assets: this.assetsFor(name, downloads),
    };
  }

  async listReleases(ref: RepoRef, limit: number) {
    const [repo, tags, downloads] = await Promise.all([
      this.getRepository(ref),
      this.json(`${this.repo(ref)}/refs/tags?pagelen=${Math.min(limit, 100)}&sort=-target.date`),
      this.downloads(ref),
    ]);
    return arr(tags.values).map((t) => this.tagToRelease(t, repo.htmlUrl, downloads)).slice(0, limit);
  }

  async getReleaseByTag(ref: RepoRef, tag: string) {
    const res = await this.request(`${this.repo(ref)}/refs/tags/${enc(tag)}`, { allow404: true });
    if (res.status === 404) return null;
    const [repo, downloads] = await Promise.all([this.getRepository(ref), this.downloads(ref)]);
    return this.tagToRelease((await res.json()) as J, repo.htmlUrl, downloads);
  }

  async getCommit(ref: RepoRef, gitRef: string) {
    const res = await this.request(`${this.repo(ref)}/commit/${enc(gitRef)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeBitbucketCommit((await res.json()) as J);
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    const body = await this.json(`${this.repo(ref)}/commits?include=${enc(head)}&exclude=${enc(base)}&pagelen=100`);
    const commits = arr(body.values).map(normalizeBitbucketCommit);
    const repo = await this.getRepository(ref);
    return { totalCommits: commits.length, commits, htmlUrl: `${repo.htmlUrl}/branches/compare/${enc(head)}%0D${enc(base)}` };
  }

  async listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const res = await this.request(`${this.repo(ref)}/pipelines/?target.commit.hash=${sha}&pagelen=50&sort=-created_on`, { allow404: true });
    if (!res.ok) return []; // Pipelines disabled for this repository.
    const repo = await this.getRepository(ref);
    return arr(((await res.json()) as J).values).map((p) => {
      const state = obj(p.state);
      const s = state.name === "COMPLETED" ? ciState(str(obj(state.result).name)) : { status: "in_progress", conclusion: null };
      return {
        externalId: str(p.uuid) ?? String(p.build_number),
        name: `Bitbucket Pipelines${str(obj(p.target).ref_name) ? ` (${str(obj(p.target).ref_name)})` : ""}`,
        runNumber: num(p.build_number),
        event: str(obj(p.trigger).name)?.toLowerCase() ?? null,
        ...s,
        headSha: sha,
        htmlUrl: `${repo.htmlUrl}/pipelines/results/${p.build_number}`,
        startedAt: date(p.created_on),
        completedAt: date(p.completed_on),
      };
    });
  }

  /** Commit statuses: Bitbucket Pipelines and external CI (Jenkins, Bamboo, scanners). */
  async listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const body = await this.json(`${this.repo(ref)}/commit/${sha}/statuses?pagelen=100`);
    return arr(body.values).map((s) => ({
      externalId: str(s.key) ?? str(s.uuid) ?? "",
      name: str(s.name) ?? str(s.key) ?? "status",
      appName: null,
      ...ciState(str(s.state)),
      htmlUrl: str(s.url),
      completedAt: date(s.updated_on),
    }));
  }
}
