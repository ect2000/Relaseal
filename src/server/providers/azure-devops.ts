// Azure DevOps Services (https://dev.azure.com/{org}) and Azure DevOps Server
// (https://host/{collection}). Auth: personal access token with Code (Read) and
// Build (Read), sent as Basic ":PAT". Repository coordinates: owner = project, name =
// repository. Tags are releases; Azure Pipelines builds are builds; commit statuses
// (pipelines, external CI, scanners) are checks.
import { HttpProvider, arr, authFrom, ciState, date, enc, num, obj, str } from "./base";
import type { Fetch } from "./github/provider";
import type {
  Comparison,
  Credential,
  NormalizedBuild,
  NormalizedCheck,
  NormalizedCommit,
  NormalizedRelease,
  NormalizedRepository,
  RepoRef,
  SourceProvider,
} from "./types";

type J = Record<string, unknown>;
const V = "api-version=7.1";
const HEX40 = /^[0-9a-f]{40}$/;

export function normalizeAzureRepo(r: J): NormalizedRepository {
  const project = obj(r.project);
  const owner = str(project.name) ?? "";
  const name = str(r.name) ?? "";
  return {
    provider: "azure_devops",
    externalId: str(r.id) ?? "",
    owner,
    name,
    fullName: `${owner}/${name}`,
    defaultBranch: str(r.defaultBranch)?.replace(/^refs\/heads\//, "") ?? null,
    htmlUrl: str(r.webUrl) ?? "",
    isPrivate: project.visibility !== "public",
  };
}

export function normalizeAzureCommit(c: J): NormalizedCommit {
  return {
    sha: str(c.commitId) ?? "",
    message: (str(c.comment) ?? "").slice(0, 2000),
    authorName: str(obj(c.author).name),
    authoredAt: date(obj(c.author).date),
    htmlUrl: str(c.remoteUrl),
  };
}

export function azureStatusState(raw: string | null) {
  return raw === "notApplicable" ? { status: "completed", conclusion: "skipped" } : ciState(raw);
}

export class AzureDevOpsProvider extends HttpProvider implements SourceProvider {
  readonly id = "azure_devops" as const;
  private repos = new Map<string, NormalizedRepository>();
  constructor(baseUrl: string, cred: Credential, fetchImpl: Fetch) {
    super(baseUrl.replace(/\/+$/, ""), authFrom(cred, (t) => `Basic ${Buffer.from(`:${t}`).toString("base64")}`), fetchImpl, "Azure DevOps");
  }

  private git(ref: RepoRef, path = "") {
    return `/${enc(ref.owner)}/_apis/git/repositories/${enc(ref.name)}${path}`;
  }

  private q(path: string, params: Record<string, string> = {}) {
    const p = new URLSearchParams(params).toString();
    return `${path}?${p ? `${p}&` : ""}${V}`;
  }

  async verify() {
    const res = await this.request("/_apis/connectionData", { allow404: true });
    if (res.ok) {
      const u = obj(((await res.json()) as J).authenticatedUser);
      return { account: str(u.providerDisplayName) ?? str(u.customDisplayName) };
    }
    await this.json(this.q("/_apis/projects", { $top: "1" }));
    return { account: null };
  }

  async listRepositories(query: string, limit: number) {
    const rows = arr((await this.json(this.q("/_apis/git/repositories"))).value).map(normalizeAzureRepo);
    const s = query.toLowerCase();
    return rows.filter((r) => !s || r.fullName.toLowerCase().includes(s)).slice(0, limit);
  }

  /**
   * Service-hook subscriptions: one git.push per repository (tags) and one shared
   * build.complete per project. Needs the "Service hooks (read & write)" permission.
   * The returned id is the git.push subscription; the shared build subscription is kept.
   */
  async ensureWebhook(ref: RepoRef, url: string, secret: string) {
    const raw = await this.json(this.q(this.git(ref)));
    const projectId = str(obj(raw.project).id) ?? "";
    const repositoryId = str(raw.id) ?? "";
    const consumerInputs = { url, httpHeaders: `X-Relaseal-Token:${secret}`, resourceDetailsToSend: "all", messagesToSend: "none", detailedMessagesToSend: "none" };
    const subs = arr((await this.json(this.q("/_apis/hooks/subscriptions"))).value).filter((x) => obj(x.consumerInputs).url === url);
    const upsert = async (eventType: string, publisherInputs: Record<string, string>, match: (x: J) => boolean) => {
      const body = { publisherId: "tfs", eventType, resourceVersion: "1.0", consumerId: "webHooks", consumerActionId: "httpRequest", publisherInputs, consumerInputs };
      const found = subs.find((x) => x.eventType === eventType && match(obj(x.publisherInputs)));
      if (found) {
        await this.send("PUT", this.q(`/_apis/hooks/subscriptions/${enc(String(found.id))}`), body);
        return { id: String(found.id), created: false };
      }
      const created = await this.send("POST", this.q("/_apis/hooks/subscriptions"), body);
      return { id: String(created?.id), created: true };
    };
    const push = await upsert("git.push", { projectId, repository: repositoryId }, (p) => p.repository === repositoryId);
    await upsert("build.complete", { projectId }, (p) => p.projectId === projectId);
    return push;
  }

  async deleteWebhook(_ref: RepoRef, id: string) {
    await this.send("DELETE", this.q(`/_apis/hooks/subscriptions/${enc(id)}`), undefined, { allow404: true });
  }

  async getRepository(ref: RepoRef) {
    const key = `${ref.owner}/${ref.name}`;
    const cached = this.repos.get(key);
    if (cached) return cached;
    const repo = normalizeAzureRepo(await this.json(this.q(this.git(ref))));
    this.repos.set(key, repo);
    return repo;
  }

  private async tags(ref: RepoRef, prefix = ""): Promise<J[]> {
    const body = await this.json(this.q(this.git(ref, "/refs"), { filter: `tags/${prefix}`, peelTags: "true", $top: "500" }));
    return arr(body.value);
  }

  private async tagCommit(ref: RepoRef, tag: string): Promise<string | null> {
    const t = (await this.tags(ref, tag)).find((r) => r.name === `refs/tags/${tag}`);
    return t ? (str(t.peeledObjectId) ?? str(t.objectId)) : null;
  }

  private async tagToRelease(ref: RepoRef, t: J, web: string): Promise<NormalizedRelease> {
    const name = (str(t.name) ?? "").replace(/^refs\/tags\//, "");
    const sha = str(t.peeledObjectId) ?? str(t.objectId);
    const commit = sha ? await this.getCommit(ref, sha).catch(() => null) : null;
    return {
      provider: "azure_devops",
      externalId: name,
      tagName: name,
      name,
      publishedAt: commit?.authoredAt ?? null,
      isPrerelease: /-(alpha|beta|rc|pre)/i.test(name),
      isDraft: false,
      htmlUrl: `${web}?version=GT${enc(name)}`,
      notes: "",
      assets: [],
    };
  }

  async listReleases(ref: RepoRef, limit: number) {
    const repo = await this.getRepository(ref);
    const tags = await this.tags(ref);
    // The refs API sorts by name; newest-looking versions first.
    const sorted = tags.sort((a, b) => (str(b.name) ?? "").localeCompare(str(a.name) ?? "", undefined, { numeric: true })).slice(0, limit);
    return Promise.all(sorted.map((t) => this.tagToRelease(ref, t, repo.htmlUrl)));
  }

  async getReleaseByTag(ref: RepoRef, tag: string) {
    const t = (await this.tags(ref, tag)).find((r) => r.name === `refs/tags/${tag}`);
    if (!t) return null;
    return this.tagToRelease(ref, t, (await this.getRepository(ref)).htmlUrl);
  }

  async getCommit(ref: RepoRef, gitRef: string) {
    const sha = HEX40.test(gitRef) ? gitRef : await this.tagCommit(ref, gitRef);
    if (!sha) return null;
    const res = await this.request(this.q(this.git(ref, `/commits/${sha}`)), { allow404: true });
    if (res.status === 404) return null;
    return normalizeAzureCommit((await res.json()) as J);
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    const type = (v: string) => (HEX40.test(v) ? "commit" : "tag");
    const body = await this.json(
      this.q(this.git(ref, "/commits"), {
        "searchCriteria.itemVersion.version": head,
        "searchCriteria.itemVersion.versionType": type(head),
        "searchCriteria.compareVersion.version": base,
        "searchCriteria.compareVersion.versionType": type(base),
        "searchCriteria.$top": "250",
      }),
    );
    const commits = arr(body.value).map(normalizeAzureCommit);
    const repo = await this.getRepository(ref);
    return { totalCommits: num(body.count) ?? commits.length, commits, htmlUrl: `${repo.htmlUrl}/branchCompare?baseVersion=G${type(base) === "tag" ? "T" : "C"}${enc(base)}&targetVersion=G${type(head) === "tag" ? "T" : "C"}${enc(head)}` };
  }

  async listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    if (!HEX40.test(sha)) return [];
    const repo = await this.getRepository(ref);
    const body = await this.json(
      this.q(`/${enc(ref.owner)}/_apis/build/builds`, { repositoryId: repo.externalId, repositoryType: "TfsGit", $top: "100", queryOrder: "queueTimeDescending" }),
    );
    return arr(body.value)
      .filter((b) => b.sourceVersion === sha)
      .map((b) => {
        const s = b.status === "completed" ? ciState(str(b.result)) : { status: "in_progress", conclusion: null };
        return {
          externalId: String(b.id),
          name: str(obj(b.definition).name) ?? "Azure Pipelines",
          runNumber: num(b.id),
          event: str(b.reason),
          ...s,
          headSha: sha,
          htmlUrl: str(obj(obj(b._links).web).href),
          startedAt: date(b.startTime),
          completedAt: date(b.finishTime),
        };
      });
  }

  async listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    if (!HEX40.test(sha)) return [];
    const body = await this.json(this.q(this.git(ref, `/commits/${sha}/statuses`), { latestOnly: "true" }));
    return arr(body.value).map((s) => {
      const c = obj(s.context);
      const name = [str(c.genre), str(c.name)].filter(Boolean).join("/") || "status";
      return { externalId: String(s.id ?? name), name, appName: null, ...azureStatusState(str(s.state)), htmlUrl: str(s.targetUrl), completedAt: date(s.creationDate) };
    });
  }
}
