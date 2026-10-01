// GitLab (gitlab.com and self-managed). Auth: personal/group/project access token with
// the read_api scope (Reporter role is enough).
import { HttpProvider, arr, ciState, date, enc, num, obj, str } from "./base";
import type { Fetch } from "./github/provider";
import type {
  Comparison,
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

export function normalizeGitLabProject(p: J): NormalizedRepository {
  const full = str(p.path_with_namespace) ?? "";
  const i = full.lastIndexOf("/");
  return {
    provider: "gitlab",
    externalId: String(p.id),
    owner: full.slice(0, i),
    name: full.slice(i + 1),
    fullName: full,
    defaultBranch: str(p.default_branch),
    htmlUrl: str(p.web_url) ?? "",
    isPrivate: p.visibility !== "public",
  };
}

export function normalizeGitLabCommit(c: J): NormalizedCommit {
  return { sha: str(c.id) ?? "", message: (str(c.message) ?? str(c.title) ?? "").slice(0, 2000), authorName: str(c.author_name), authoredAt: date(c.authored_date), htmlUrl: str(c.web_url) };
}

export function normalizeGitLabRelease(r: J): NormalizedRelease {
  const tag = str(r.tag_name) ?? "";
  const assets: NormalizedAsset[] = arr(obj(r.assets).links).map((l) => ({
    externalId: String(l.id),
    name: str(l.name) ?? "asset",
    contentType: null,
    sizeBytes: 0,
    downloadUrl: str(l.direct_asset_url) ?? str(l.url) ?? "",
    sha256: null,
  }));
  return {
    provider: "gitlab",
    externalId: tag,
    tagName: tag,
    name: str(r.name),
    publishedAt: date(r.released_at) ?? date(r.created_at),
    isPrerelease: r.upcoming_release === true,
    isDraft: false,
    htmlUrl: str(obj(r._links).self),
    notes: (str(r.description) ?? "").slice(0, 20000),
    assets: assets.filter((a) => a.downloadUrl),
  };
}

function tagAsRelease(t: J, web: string): NormalizedRelease {
  const name = str(t.name) ?? "";
  const c = obj(t.commit);
  return { provider: "gitlab", externalId: name, tagName: name, name, publishedAt: date(c.created_at) ?? date(c.committed_date), isPrerelease: false, isDraft: false, htmlUrl: `${web}/-/tags/${enc(name)}`, notes: str(t.message) ?? "", assets: [] };
}

export class GitLabProvider extends HttpProvider implements SourceProvider {
  readonly id = "gitlab" as const;
  constructor(baseUrl: string, token: string | null, fetchImpl: Fetch) {
    super(`${baseUrl.replace(/\/+$/, "")}/api/v4`, token ? `Bearer ${token}` : null, fetchImpl, "GitLab");
  }

  private project(ref: RepoRef) {
    return `/projects/${enc(`${ref.owner}/${ref.name}`)}`;
  }

  async verify() {
    const u = await this.json("/user");
    return { account: str(u.username) };
  }

  async listRepositories(query: string, limit: number) {
    const q = new URLSearchParams({ per_page: String(Math.min(limit, 100)), order_by: "last_activity_at", simple: "true" });
    if (query) q.set("search", query);
    if (this.authHeader) q.set("membership", "true");
    else q.set("visibility", "public");
    return (await this.json<J[]>(`/projects?${q}`)).map(normalizeGitLabProject);
  }

  async getRepository(ref: RepoRef) {
    return normalizeGitLabProject(await this.json(this.project(ref)));
  }

  async listReleases(ref: RepoRef, limit: number): Promise<NormalizedRelease[]> {
    const releases = await this.json<J[]>(`${this.project(ref)}/releases?per_page=${Math.min(limit, 100)}&order_by=released_at`);
    if (releases.length) return releases.map(normalizeGitLabRelease).slice(0, limit);
    // Projects without GitLab Releases: tags are the release identity.
    const repo = await this.getRepository(ref);
    const tags = await this.json<J[]>(`${this.project(ref)}/repository/tags?per_page=${Math.min(limit, 100)}&order_by=updated`);
    return tags.map((t) => tagAsRelease(t, repo.htmlUrl)).slice(0, limit);
  }

  async getReleaseByTag(ref: RepoRef, tag: string) {
    const res = await this.request(`${this.project(ref)}/releases/${enc(tag)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeGitLabRelease((await res.json()) as J);
  }

  async getCommit(ref: RepoRef, gitRef: string) {
    const res = await this.request(`${this.project(ref)}/repository/commits/${enc(gitRef)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeGitLabCommit((await res.json()) as J);
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    const body = await this.json(`${this.project(ref)}/repository/compare?from=${enc(base)}&to=${enc(head)}`);
    const commits = arr(body.commits).map(normalizeGitLabCommit);
    return { totalCommits: commits.length, commits, htmlUrl: str(body.web_url) };
  }

  async listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const rows = await this.json<J[]>(`${this.project(ref)}/pipelines?sha=${sha}&per_page=50`);
    return rows.map((p) => {
      const s = ciState(str(p.status));
      return {
        externalId: String(p.id),
        name: str(p.name) ?? `pipeline (${str(p.source) ?? "ci"})`,
        runNumber: num(p.iid),
        event: str(p.source),
        ...s,
        headSha: str(p.sha) ?? sha,
        htmlUrl: str(p.web_url),
        startedAt: date(p.created_at),
        completedAt: s.status === "completed" ? date(p.updated_at) : null,
      };
    });
  }

  /** GitLab security scans (SAST, dependency scanning, secret detection…) are pipeline jobs. */
  async listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    const pipelines = (await this.listRunsForCommit(ref, sha)).slice(0, 3);
    const out: NormalizedCheck[] = [];
    for (const p of pipelines) {
      const jobs = await this.json<J[]>(`${this.project(ref)}/pipelines/${p.externalId}/jobs?per_page=100`);
      for (const j of jobs) {
        const s = ciState(str(j.status));
        out.push({ externalId: String(j.id), name: `${str(j.stage) ?? "job"}: ${str(j.name) ?? ""}`, appName: "GitLab CI", ...s, htmlUrl: str(j.web_url), completedAt: date(j.finished_at) });
      }
    }
    return out;
  }
}
