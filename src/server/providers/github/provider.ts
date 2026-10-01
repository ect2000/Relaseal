// GitHub implementation of the source-provider contracts. All requests go to the
// fixed API origin; repository coordinates are validated before being placed in
// paths, so user input can never redirect requests elsewhere (SSRF).
import {
  ProviderError,
  type Comparison,
  type NormalizedAsset,
  type NormalizedBuild,
  type NormalizedCheck,
  type NormalizedCommit,
  type NormalizedRelease,
  type NormalizedRepository,
  type RepoRef,
  type SourceProvider,
} from "../types";
import {
  normalizeCheck,
  normalizeCommit,
  normalizeRelease,
  normalizeRepository,
  normalizeRun,
} from "./normalize";
import { snappyDecompress } from "../../supplychain/snappy";

export const GITHUB_API = "https://api.github.com";
const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO = /^[A-Za-z0-9._-]{1,100}$/;
const ASSET_HOSTS = [/\.githubusercontent\.com$/, /^github\.com$/];

export type Fetch = typeof fetch;
export type TokenSource = () => Promise<string | null>;

export function parseRepoInput(input: string): RepoRef | null {
  const t = input.trim().replace(/\.git$/, "").replace(/\/+$/, "");
  const m =
    /^git@github\.com:([^/\s]+)\/([^/\s]+)$/i.exec(t) ??
    /^(?:https?:\/\/(?:www\.)?github\.com\/)?([^/\s]+)\/([^/\s]+)$/i.exec(t);
  if (!m) return null;
  const [, owner, name] = m;
  return OWNER.test(owner) && REPO.test(name) && name !== "." && name !== ".." ? { owner, name } : null;
}

function repoPath(ref: RepoRef) {
  if (!OWNER.test(ref.owner) || !REPO.test(ref.name) || ref.name === "." || ref.name === "..")
    throw new ProviderError("Invalid repository coordinates");
  return `/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.name)}`;
}

const enc = (ref: string) => ref.split("/").map(encodeURIComponent).join("/");

export class GitHubProvider implements SourceProvider {
  readonly id = "github" as const;
  /**
   * apiBase: https://api.github.com, or https://<host>/api/v3 for GitHub Enterprise Server.
   * installation: the token is a GitHub App installation token (lists the installation's repositories).
   */
  constructor(
    private token: TokenSource,
    private fetchImpl: Fetch = fetch,
    private apiBase: string = GITHUB_API,
    private installation = false,
  ) {}

  async verify() {
    const u = await this.json<{ login?: string }>("/user");
    return { account: u.login ?? null };
  }

  async listRepositories(query: string, limit: number): Promise<NormalizedRepository[]> {
    const q = query.toLowerCase();
    const out: NormalizedRepository[] = [];
    for (let page = 1; out.length < limit && page <= 30; page++) {
      const rows = this.installation
        ? ((await this.json<{ repositories?: Record<string, unknown>[] }>(`/installation/repositories?per_page=100&page=${page}`)).repositories ?? [])
        : await this.json<Record<string, unknown>[]>(`/user/repos?per_page=100&page=${page}&sort=pushed&affiliation=owner,collaborator,organization_member`);
      out.push(...rows.filter((r) => r.archived !== true).map(normalizeRepository).filter((r) => !q || r.fullName.toLowerCase().includes(q)));
      if (rows.length < 100) break;
    }
    return out.slice(0, limit);
  }

  /** GitHub artifact attestations for a digest (build provenance, SBOM attestations…). */
  async listAttestations(ref: RepoRef, sha256: string): Promise<unknown[]> {
    if (!/^[0-9a-f]{64}$/.test(sha256)) return [];
    const res = await this.request(`${repoPath(ref)}/attestations/sha256:${sha256}?per_page=30`, { allow404: true });
    if (res.status === 404) return [];
    const body = (await res.json()) as { attestations?: { bundle?: unknown; bundle_url?: string }[] };
    const out: unknown[] = [];
    for (const a of (body.attestations ?? []).slice(0, 10)) {
      if (a.bundle) {
        out.push(a.bundle);
        continue;
      }
      if (!a.bundle_url) continue;
      const u = new URL(a.bundle_url);
      if (u.protocol !== "https:") continue;
      // Signed storage URL: fetched without credentials. Bundles are Snappy-compressed (.json.sn).
      const blob = await networkCall("GitHub attestation storage", () => this.fetchImpl(u, { signal: AbortSignal.timeout(20000), cache: "no-store", redirect: "error" }));
      if (!blob.ok) continue;
      const bytes = await readCapped(blob, 4 * 1024 * 1024);
      try {
        const text = u.pathname.endsWith(".sn") ? Buffer.from(snappyDecompress(bytes)).toString("utf8") : Buffer.from(bytes).toString("utf8");
        out.push(JSON.parse(text));
      } catch {
        /* skip unreadable bundle */
      }
    }
    return out;
  }

  /** Repository webhook (needs admin:repo_hook / Webhooks write). */
  async ensureWebhook(ref: RepoRef, url: string, secret: string) {
    const config = { url, content_type: "json", secret, insecure_ssl: "0" };
    const events = ["release", "create", "workflow_run", "check_suite"];
    const hooks = await this.json<{ id: number; config?: { url?: string } }[]>(`${repoPath(ref)}/hooks?per_page=100`);
    const existing = hooks.find((h) => h.config?.url === url);
    const send = (method: string, path: string, body: unknown) =>
      this.request(path, { method, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });
    if (existing) {
      await send("PATCH", `${repoPath(ref)}/hooks/${existing.id}`, { config, events, active: true });
      return { id: String(existing.id), created: false };
    }
    const h = (await (await send("POST", `${repoPath(ref)}/hooks`, { name: "web", config, events, active: true })).json()) as { id: number };
    return { id: String(h.id), created: true };
  }

  async deleteWebhook(ref: RepoRef, id: string) {
    if (!/^\d+$/.test(id)) return;
    await this.request(`${repoPath(ref)}/hooks/${id}`, { method: "DELETE", allow404: true });
  }

  private async request(path: string, init: RequestInit & { allow404?: boolean } = {}): Promise<Response> {
    const token = await this.token();
    const res = await networkCall("GitHub", () => this.fetchImpl(`${this.apiBase}${path}`, {
      ...init,
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Relaseal",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(init.headers ?? {}),
      },
      redirect: init.redirect ?? "follow",
      signal: init.signal ?? AbortSignal.timeout(20000),
      cache: "no-store",
    }));
    if (res.status === 404 && init.allow404) return res;
    if (res.status >= 400) {
      const remaining = res.headers.get("x-ratelimit-remaining");
      if ((res.status === 403 || res.status === 429) && remaining === "0")
        throw new ProviderError("GitHub API rate limit reached; retry later or configure the GitHub App.", res.status, true);
      if (res.status === 404) throw new ProviderError("Not found on GitHub (or not accessible with current credentials).", 404);
      if (res.status === 401 || res.status === 403) throw new ProviderError("GitHub denied access to this resource.", res.status);
      throw new ProviderError(`GitHub API error ${res.status}`, res.status, res.status >= 500);
    }
    return res;
  }

  private async json<T = Record<string, unknown>>(path: string): Promise<T> {
    return (await (await this.request(path)).json()) as T;
  }

  async getRepository(ref: RepoRef): Promise<NormalizedRepository> {
    return normalizeRepository(await this.json(repoPath(ref)));
  }

  async listReleases(ref: RepoRef, limit: number): Promise<NormalizedRelease[]> {
    const out: NormalizedRelease[] = [];
    for (let page = 1; out.length < limit && page <= 10; page++) {
      const rows = await this.json<Record<string, unknown>[]>(`${repoPath(ref)}/releases?per_page=${Math.min(100, limit)}&page=${page}`);
      out.push(...rows.map(normalizeRelease).filter((r) => !r.isDraft));
      if (rows.length < Math.min(100, limit)) break;
    }
    return out.slice(0, limit);
  }

  async getReleaseByTag(ref: RepoRef, tag: string): Promise<NormalizedRelease | null> {
    const res = await this.request(`${repoPath(ref)}/releases/tags/${enc(tag)}`, { allow404: true });
    if (res.status === 404) return null;
    return normalizeRelease(await res.json());
  }

  async getCommit(ref: RepoRef, gitRef: string): Promise<NormalizedCommit | null> {
    const res = await this.request(`${repoPath(ref)}/commits/${enc(gitRef)}`, { allow404: true });
    if (res.status === 404 || res.status === 422) return null;
    return normalizeCommit(await res.json());
  }

  async compare(ref: RepoRef, base: string, head: string): Promise<Comparison> {
    const body = await this.json<Record<string, unknown>>(
      `${repoPath(ref)}/compare/${enc(base)}...${enc(head)}?per_page=250`,
    );
    const commits = Array.isArray(body.commits) ? body.commits.map((c) => normalizeCommit(c as Record<string, unknown>)) : [];
    return {
      totalCommits: typeof body.total_commits === "number" ? body.total_commits : commits.length,
      commits,
      htmlUrl: typeof body.html_url === "string" ? body.html_url : null,
    };
  }

  async listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const body = await this.json<{ workflow_runs?: Record<string, unknown>[] }>(
      `${repoPath(ref)}/actions/runs?head_sha=${sha}&per_page=50`,
    );
    return (body.workflow_runs ?? []).map(normalizeRun);
  }

  async listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]> {
    if (!/^[0-9a-f]{40}$/.test(sha)) return [];
    const body = await this.json<{ check_runs?: Record<string, unknown>[] }>(
      `${repoPath(ref)}/commits/${sha}/check-runs?per_page=100`,
    );
    return (body.check_runs ?? []).map(normalizeCheck);
  }

  async downloadAsset(ref: RepoRef, asset: NormalizedAsset, maxBytes: number): Promise<Uint8Array> {
    if (asset.sizeBytes > maxBytes) throw new ProviderError(`Asset larger than ${maxBytes} bytes`);
    if (!/^\d+$/.test(asset.externalId)) throw new ProviderError("Invalid asset id");
    const res = await this.request(`${repoPath(ref)}/releases/assets/${asset.externalId}`, {
      headers: { Accept: "application/octet-stream" },
      redirect: "manual",
    });
    let body: Response = res;
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      const target = location ? new URL(location) : null;
      const ownHost = this.apiBase !== GITHUB_API && target?.hostname === new URL(this.apiBase).hostname;
      if (!target || target.protocol !== "https:" || !(ownHost || ASSET_HOSTS.some((h) => h.test(target.hostname))))
        throw new ProviderError("Unexpected asset download redirect");
      // Signed URL: no credentials forwarded to the storage host.
      body = await networkCall("GitHub asset storage", () => this.fetchImpl(target, { signal: AbortSignal.timeout(60000), cache: "no-store", redirect: "error" }));
      if (!body.ok) throw new ProviderError(`Asset download failed (${body.status})`, body.status, true);
    }
    return readCapped(body, maxBytes);
  }
}

/** Turns transport failures (DNS, TLS, timeouts) into retryable provider errors. */
export async function networkCall<T>(service: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ProviderError) throw e;
    const timeout = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
    throw new ProviderError(`${service} could not be reached (${timeout ? "timeout" : "network error"}). It will be retried automatically.`, undefined, true);
  }
}

export async function readCapped(res: Response, maxBytes: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > maxBytes) throw new ProviderError(`Download larger than ${maxBytes} bytes`);
  if (!res.body) return new Uint8Array(await res.arrayBuffer()).slice(0, maxBytes);
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new ProviderError(`Download larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}
