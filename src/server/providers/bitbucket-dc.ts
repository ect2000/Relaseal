// Bitbucket Data Center / Server (self-managed). Auth: HTTP access token (project or
// repository read) as Bearer, or "username:token" as Basic. Tags are releases; build
// statuses (Bamboo, Jenkins, any CI posting to the build-status API) are builds and checks.
// Repository coordinates: owner = project key (or ~user), name = repository slug.
import { HttpProvider, arr, ciState, date, enc, num, obj, str } from "./base";
import type { Fetch } from "./github/provider";
import type {
  Comparison,
  NormalizedBuild,
  NormalizedCheck,
  NormalizedCommit,
  NormalizedRelease,
  NormalizedRepository,
  RepoRef,
  SourceProvider,
} from "./types";
import { bitbucketAuth } from "./bitbucket";

type J = Record<string, unknown>;

export function normalizeBitbucketDcRepo(r: J): NormalizedRepository {
  const project = obj(r.project);
  const key = str(project.key) ?? "";
  const slug = str(r.slug) ?? "";
  return {
    provider: "bitbucket_dc",
    externalId: String(r.id),
    owner: key,
    name: slug,
    fullName: `${key}/${slug}`,
    defaultBranch: null,
    htmlUrl: str(arr(obj(r.links).self)[0]?.href) ?? "",
    isPrivate: r.public !== true && project.public !== true,
  };
}

export function normalizeBitbucketDcCommit(c: J, web: string | null): NormalizedCommit {
  const id = str(c.id) ?? "";
  return {
    sha: id,
    message: (str(c.message) ?? "").slice(0, 2000),
    authorName: str(obj(c.author).displayName) ?? str(obj(c.author).name),
    authoredAt: date(c.authorTimestamp),
    htmlUrl: web && id ? `${web}/commits/${id}` : null,
  };
}

export class BitbucketDcProvider extends HttpProvider implements SourceProvider {
  readonly id = "bitbucket_dc" as const;
  private readonly base: string;
  constructor(baseUrl: string, token: string | null, fetchImpl: Fetch) {
    const base = baseUrl.replace(/\/+$/, "");
    super(`${base}/rest`, bitbucketAuth(token), fetchImpl, "Bitbucket Data Center");
    this.base = base;
  }

  private repo(ref: RepoRef) {
    return `/api/1.0/projects/${enc(ref.owner)}/repos/${enc(ref.name)}`;
  }

  private web(ref: RepoRef) {
    const p = ref.owner.startsWith("~") ? `users/${enc(ref.owner.slice(1))}` : `projects/${enc(ref.owner)}`;
    return `${this.base}/${p}/repos/${enc(ref.name)}`;
  }

  async verify() {
    const res = await this.request("/api/1.0/repos?limit=1&permission=REPO_READ");
    return { account: res.headers.get("x-ausername") };
  }

  async listRepositories(query: string, limit: number) {
    const q = new URLSearchParams({ limit: String(Math.min(limit, 100)), permission: "REPO_READ" });
    if (query) q.set("name", query);
    return arr((await this.json(`/api/1.0/repos?${q}`)).values).map(normalizeBitbucketDcRepo);
  }

  async getRepository(ref: RepoRef) {
    const repo = normalizeBitbucketDcRepo(await this.json(this.repo(ref)));
    const res = await this.request(`${this.repo(ref)}/branches/default`, { allow404: true }).catch(() => null);
    if (res?.ok) repo.defaultBranch = str(((await res.json()) as J).displayId);
    return repo;
  }

  private async tagToRelease(ref: RepoRef, t: J): Promise<NormalizedRelease> {
    const name = str(t.displayId) ?? "";
    const sha = str(t.latestCommit);
    const commit = sha ? await this.getCommit(ref, sha).catch(() => null) : null;
    return {
      provider: "bitbucket_dc",
      externalId: name,
      tagName: name,
      name,
      publishedAt: commit?.authoredAt ?? null,
      isPrerelease: /-(alpha|beta|rc|pre)/i.test(name),
      isDraft: false,
      htmlUrl: `${this.web(ref)}/browse?at=${enc(`refs/tags/${name}`)}`,
      notes: "",
      assets: [],
    };
  }

  async listReleases(ref: RepoRef, limit: number) {
    const body = await this.json(`${this.repo(ref)}/tags?limit=${Math.min(limit, 100)}&orderBy=MODIFICATION`);
    return Promise.all(arr(body.values).slice(0, limit).map((t) => this.tagToRelease(ref, t)));
  }

  async getReleaseByTag(ref: RepoRef, tag: string) {
    const res = await this.request(`${this.repo(ref)}/tags/${enc(tag)}`, { allow404: true });
    if (res.status === 404) return null;
    return this.tagToRelease(ref, (await res.json()) as J);
  }

  async getCommit(ref: RepoRef, gitRef: string) {
    let id = gitRef;
    if (!/^[0-9a-f]{40}$/.test(gitRef)) {
      const tag = await this.request(`${this.repo(ref)}/tags/${enc(gitRef)}`, { allow404: true });
      if (tag.status === 404) return null;
      id = str(((await tag.json()) as J).latestCommit) ?? "";
      if (!id) return null;
    }
    const res = await this.request(`${this.repo(ref)}/commits/${enc(id)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeBitbucketDcCommit((await res.json()) as J, this.web(ref));
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    // Bitbucket Server semantics: commits reachable from `from` (head) but not from `to` (base).
    const body = await this.json(`${this.repo(ref)}/compare/commits?from=${enc(head)}&to=${enc(base)}&limit=250`);
    const commits = arr(body.values).map((c) => normalizeBitbucketDcCommit(c, this.web(ref)));
    return { totalCommits: commits.length, commits, htmlUrl: `${this.web(ref)}/compare/commits?sourceBranch=${enc(head)}&targetBranch=${enc(base)}` };
  }

  private async buildStatuses(sha: string): Promise<J[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const res = await this.request(`/build-status/1.0/commits/${sha}?limit=100`, { allow404: true });
    if (!res.ok) return [];
    return arr(((await res.json()) as J).values);
  }

  async listRunsForCommit(_ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    return (await this.buildStatuses(sha)).map((b) => {
      const s = ciState(str(b.state));
      return {
        externalId: str(b.key) ?? "",
        name: str(b.name) ?? str(b.key) ?? "build",
        runNumber: num(Number(/(\d+)$/.exec(str(b.key) ?? "")?.[1] ?? NaN)),
        event: null,
        ...s,
        headSha: sha,
        htmlUrl: str(b.url),
        startedAt: null,
        completedAt: s.status === "completed" ? date(b.dateAdded) : null,
      };
    });
  }

  async listChecksForCommit(_ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    return (await this.buildStatuses(sha)).map((b) => ({
      externalId: str(b.key) ?? "",
      name: str(b.name) ?? str(b.key) ?? "build",
      appName: null,
      ...ciState(str(b.state)),
      htmlUrl: str(b.url),
      completedAt: date(b.dateAdded),
    }));
  }
}
