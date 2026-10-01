// Pure mapping from GitHub REST payloads to normalized provider types.
import type {
  NormalizedAsset,
  NormalizedBuild,
  NormalizedCheck,
  NormalizedCommit,
  NormalizedRelease,
  NormalizedRepository,
} from "../types";

type J = Record<string, unknown>;
const s = (v: unknown) => (typeof v === "string" ? v : null);
const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const d = (v: unknown) => {
  const x = s(v);
  if (!x) return null;
  const t = new Date(x);
  return Number.isNaN(t.getTime()) ? null : t;
};
const o = (v: unknown): J => (v && typeof v === "object" ? (v as J) : {});

export function normalizeRepository(r: J): NormalizedRepository {
  const owner = o(r.owner);
  return {
    provider: "github",
    externalId: String(r.id),
    owner: s(owner.login) ?? "",
    name: s(r.name) ?? "",
    fullName: s(r.full_name) ?? "",
    defaultBranch: s(r.default_branch),
    htmlUrl: s(r.html_url) ?? "",
    isPrivate: r.private === true,
  };
}

export function normalizeAsset(a: J): NormalizedAsset {
  const digest = s(a.digest);
  const sha256 = digest && /^sha256:[0-9a-f]{64}$/i.test(digest) ? digest.slice(7).toLowerCase() : null;
  return {
    externalId: String(a.id),
    name: s(a.name) ?? "asset",
    contentType: s(a.content_type),
    sizeBytes: n(a.size) ?? 0,
    downloadUrl: s(a.browser_download_url) ?? "",
    sha256,
  };
}

export function normalizeRelease(r: J): NormalizedRelease {
  return {
    provider: "github",
    externalId: String(r.id),
    tagName: s(r.tag_name) ?? "",
    name: s(r.name),
    publishedAt: d(r.published_at) ?? d(r.created_at),
    isPrerelease: r.prerelease === true,
    isDraft: r.draft === true,
    htmlUrl: s(r.html_url),
    notes: (s(r.body) ?? "").slice(0, 20000),
    assets: Array.isArray(r.assets) ? r.assets.map((a) => normalizeAsset(o(a))) : [],
  };
}

export function normalizeCommit(c: J): NormalizedCommit {
  const commit = o(c.commit);
  const author = o(commit.author);
  return {
    sha: s(c.sha) ?? "",
    message: (s(commit.message) ?? "").slice(0, 2000),
    authorName: s(author.name),
    authoredAt: d(author.date),
    htmlUrl: s(c.html_url),
  };
}

export function normalizeRun(r: J): NormalizedBuild {
  return {
    externalId: String(r.id),
    name: s(r.name) ?? s(r.display_title) ?? "workflow",
    runNumber: n(r.run_number),
    event: s(r.event),
    status: s(r.status) ?? "unknown",
    conclusion: s(r.conclusion),
    headSha: s(r.head_sha) ?? "",
    htmlUrl: s(r.html_url),
    startedAt: d(r.run_started_at) ?? d(r.created_at),
    completedAt: r.status === "completed" ? d(r.updated_at) : null,
  };
}

export function normalizeCheck(c: J): NormalizedCheck {
  return {
    externalId: String(c.id),
    name: s(c.name) ?? "check",
    appName: s(o(c.app).name),
    status: s(c.status) ?? "unknown",
    conclusion: s(c.conclusion),
    htmlUrl: s(c.html_url),
    completedAt: d(c.completed_at),
  };
}
