// Gitea and Forgejo (Codeberg, self-hosted). Auth: access token with read:repository
// (and read:user for verification). Gitea/Forgejo Actions and external CI report
// through commit statuses; statuses that link to an Actions run are grouped into builds.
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

type J = Record<string, unknown>;

export function normalizeGiteaRepo(r: J): NormalizedRepository {
  return {
    provider: "gitea",
    externalId: String(r.id),
    owner: str(obj(r.owner).login) ?? (str(r.full_name) ?? "").split("/")[0],
    name: str(r.name) ?? "",
    fullName: str(r.full_name) ?? "",
    defaultBranch: str(r.default_branch),
    htmlUrl: str(r.html_url) ?? "",
    isPrivate: r.private === true || r.internal === true,
  };
}

export function normalizeGiteaCommit(c: J): NormalizedCommit {
  const inner = obj(c.commit);
  return {
    sha: str(c.sha) ?? str(c.id) ?? "",
    message: (str(inner.message) ?? str(c.message) ?? "").slice(0, 2000),
    authorName: str(obj(inner.author).name) ?? str(obj(c.author).name),
    authoredAt: date(obj(inner.author).date) ?? date(c.timestamp),
    htmlUrl: str(c.html_url) ?? str(c.url),
  };
}

export function normalizeGiteaRelease(r: J): NormalizedRelease {
  return {
    provider: "gitea",
    externalId: String(r.id),
    tagName: str(r.tag_name) ?? "",
    name: str(r.name),
    publishedAt: date(r.published_at) ?? date(r.created_at),
    isPrerelease: r.prerelease === true,
    isDraft: r.draft === true,
    htmlUrl: str(r.html_url),
    notes: (str(r.body) ?? "").slice(0, 20000),
    assets: arr(r.assets).map((a) => ({
      externalId: String(a.id),
      name: str(a.name) ?? "asset",
      contentType: null,
      sizeBytes: num(a.size) ?? 0,
      downloadUrl: str(a.browser_download_url) ?? "",
      sha256: null,
    })),
  };
}

export class GiteaProvider extends HttpProvider implements SourceProvider {
  readonly id = "gitea" as const;
  private readonly web: string;
  constructor(baseUrl: string, token: string | null, fetchImpl: Fetch) {
    const base = baseUrl.replace(/\/+$/, "");
    super(`${base}/api/v1`, token ? `token ${token}` : null, fetchImpl, "Gitea");
    this.web = base;
  }

  private repo(ref: RepoRef) {
    return `/repos/${enc(ref.owner)}/${enc(ref.name)}`;
  }

  async verify() {
    const u = await this.json("/user");
    return { account: str(u.login) };
  }

  async listRepositories(query: string, limit: number) {
    const q = new URLSearchParams({ limit: String(Math.min(limit, 50)), sort: "updated", order: "desc" });
    if (query) q.set("q", query);
    const body = await this.json(`/repos/search?${q}`);
    return arr(body.data).map(normalizeGiteaRepo);
  }

  async getRepository(ref: RepoRef) {
    return normalizeGiteaRepo(await this.json(this.repo(ref)));
  }

  async listReleases(ref: RepoRef, limit: number) {
    const rows = await this.json<J[]>(`${this.repo(ref)}/releases?limit=${Math.min(limit, 50)}&draft=false`);
    return rows.map(normalizeGiteaRelease).filter((r) => !r.isDraft).slice(0, limit);
  }

  async getReleaseByTag(ref: RepoRef, tag: string) {
    const res = await this.request(`${this.repo(ref)}/releases/tags/${enc(tag)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeGiteaRelease((await res.json()) as J);
  }

  async getCommit(ref: RepoRef, gitRef: string) {
    const res = await this.request(`${this.repo(ref)}/git/commits/${enc(gitRef)}?stat=false&files=false`, { allow404: true });
    if (res.status === 404 || res.status === 422) return null;
    return normalizeGiteaCommit((await res.json()) as J);
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    const body = await this.json(`${this.repo(ref)}/compare/${enc(base)}...${enc(head)}?files=false&verification=false`);
    const commits = arr(body.commits).map(normalizeGiteaCommit);
    return { totalCommits: num(body.total_commits) ?? commits.length, commits, htmlUrl: `${this.web}/${enc(ref.owner)}/${enc(ref.name)}/compare/${enc(base)}...${enc(head)}` };
  }

  private async statuses(ref: RepoRef, sha: string): Promise<J[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    // Newest first; keep the latest status per context.
    const rows = await this.json<J[]>(`${this.repo(ref)}/commits/${sha}/statuses?limit=100&sort=recentupdate`);
    const seen = new Map<string, J>();
    for (const s of rows) {
      const key = str(s.context) ?? String(s.id);
      if (!seen.has(key)) seen.set(key, s);
    }
    return [...seen.values()];
  }

  private absolute(u: string | null) {
    if (!u) return null;
    try {
      return new URL(u, this.web + "/").toString();
    } catch {
      return null;
    }
  }

  /** Actions runs, reconstructed from the job statuses that link to them. */
  async listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    const runs = new Map<string, { name: string; states: string[]; url: string | null; start: Date | null; end: Date | null }>();
    for (const s of await this.statuses(ref, sha)) {
      const url = str(s.target_url) ?? "";
      const m = /\/actions\/runs\/(\d+)/.exec(url);
      if (!m) continue;
      const ctx = str(s.context) ?? "";
      const r = runs.get(m[1]) ?? { name: ctx.split(" / ")[0] || "Actions", states: [], url: this.absolute(url.slice(0, url.indexOf(m[0]) + m[0].length)), start: null, end: null };
      r.states.push(str(s.status) ?? str(s.state) ?? "");
      const c = date(s.created_at), u = date(s.updated_at);
      if (c && (!r.start || c < r.start)) r.start = c;
      if (u && (!r.end || u > r.end)) r.end = u;
      runs.set(m[1], r);
    }
    return [...runs.entries()].map(([id, r]) => {
      const states = r.states.map((x) => ciState(x));
      const running = states.some((x) => x.status !== "completed");
      const conclusion = running ? null : states.some((x) => x.conclusion === "failure") ? "failure" : states.some((x) => x.conclusion === "success") ? "success" : (states[0]?.conclusion ?? null);
      return { externalId: id, name: r.name, runNumber: Number(id), event: null, status: running ? "in_progress" : "completed", conclusion, headSha: sha, htmlUrl: r.url, startedAt: r.start, completedAt: running ? null : r.end };
    });
  }

  async listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    return (await this.statuses(ref, sha)).map((s) => ({
      externalId: String(s.id),
      name: str(s.context) ?? "status",
      appName: /\/actions\/runs\//.test(str(s.target_url) ?? "") ? "Actions" : null,
      ...ciState(str(s.status) ?? str(s.state)),
      htmlUrl: this.absolute(str(s.target_url)),
      completedAt: date(s.updated_at),
    }));
  }
}
