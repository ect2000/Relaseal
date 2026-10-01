// Verifies and normalises source-provider webhooks into two effects: "a release/tag
// appeared" and "CI finished for a commit". Pure functions; no I/O.
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { ProviderId } from "./types";

type J = Record<string, unknown>;

export type WebhookAction =
  | { kind: "release"; repo: string; tag: string; name?: string | null; providerReleaseId?: string | null; isPrerelease?: boolean; htmlUrl?: string | null }
  | { kind: "ci"; repo: string; sha: string };

export interface ParsedWebhook {
  deliveryId: string;
  event: string;
  ping: boolean;
  actions: WebhookAction[];
}

const ZERO = /^0+$/;
const s = (v: unknown) => (typeof v === "string" ? v : null);
const o = (v: unknown): J => (v && typeof v === "object" && !Array.isArray(v) ? (v as J) : {});
const a = (v: unknown): J[] => (Array.isArray(v) ? (v as J[]) : []);
const id = (v: unknown) => (typeof v === "number" || typeof v === "string" ? String(v) : "");

function safeEqual(x: string, y: string) {
  const bx = Buffer.from(x), by = Buffer.from(y);
  return bx.length === by.length && timingSafeEqual(bx, by);
}

function hmacHex(secret: string, raw: string) {
  return createHmac("sha256", secret).update(raw, "utf8").digest("hex");
}

/** Checks the provider's authentication scheme. */
export function verifyWebhook(provider: ProviderId, secret: string, headers: Headers, raw: string): boolean {
  const h = (k: string) => headers.get(k) ?? "";
  switch (provider) {
    case "gitlab":
      return safeEqual(h("x-gitlab-token"), secret);
    case "bitbucket":
    case "bitbucket_dc":
      return safeEqual(h("x-hub-signature").toLowerCase(), `sha256=${hmacHex(secret, raw)}`);
    case "github":
      return safeEqual(h("x-hub-signature-256").toLowerCase(), `sha256=${hmacHex(secret, raw)}`);
    case "gitea": {
      const mac = hmacHex(secret, raw);
      const sig = h("x-forgejo-signature") || h("x-gitea-signature");
      return sig ? safeEqual(sig.toLowerCase(), mac) : safeEqual(h("x-hub-signature-256").toLowerCase(), `sha256=${mac}`);
    }
    case "azure_devops": {
      if (h("x-relaseal-token")) return safeEqual(h("x-relaseal-token"), secret);
      const m = /^Basic\s+(.+)$/i.exec(h("authorization"));
      if (!m) return false;
      const decoded = Buffer.from(m[1], "base64").toString("utf8");
      return safeEqual(decoded.slice(decoded.indexOf(":") + 1), secret);
    }
  }
}

const tagOf = (ref: string | null) => (ref && ref.startsWith("refs/tags/") ? ref.slice(10) : null);

/** Normalises a verified payload. Returns null for malformed bodies. */
export function parseWebhook(provider: ProviderId, headers: Headers, raw: string): ParsedWebhook | null {
  let p: J;
  try {
    p = o(JSON.parse(raw));
  } catch {
    return null;
  }
  const h = (k: string) => headers.get(k) ?? "";
  const bodyId = createHash("sha256").update(raw).digest("hex");
  const actions: WebhookAction[] = [];
  let event = "";
  let deliveryId = "";
  let ping = false;

  switch (provider) {
    case "gitlab": {
      event = s(p.object_kind) ?? h("x-gitlab-event");
      deliveryId = h("x-gitlab-event-uuid") || h("idempotency-key") || bodyId;
      const project = String(p.project_id ?? o(p.project).id ?? "");
      if (event === "tag_push") {
        const tag = tagOf(s(p.ref));
        if (tag && !ZERO.test(s(p.after) ?? "0")) actions.push({ kind: "release", repo: project, tag });
      } else if (event === "release" && ["create", "update"].includes(s(p.action) ?? "")) {
        const tag = s(p.tag);
        if (tag) actions.push({ kind: "release", repo: project, tag, name: s(p.name), providerReleaseId: tag, htmlUrl: s(p.url), isPrerelease: p.upcoming_release === true });
      } else if (event === "pipeline") {
        const attr = o(p.object_attributes);
        if (["success", "failed", "canceled", "skipped"].includes(s(attr.status) ?? "") && s(attr.sha)) actions.push({ kind: "ci", repo: project, sha: s(attr.sha)! });
      }
      break;
    }
    case "bitbucket": {
      event = h("x-event-key");
      deliveryId = h("x-request-uuid") || bodyId;
      ping = event === "diagnostics:ping";
      const repo = s(o(p.repository).uuid) ?? "";
      if (event === "repo:push") {
        for (const c of a(o(p.push).changes)) {
          const n = o(c.new);
          if (n.type === "tag" && s(n.name)) actions.push({ kind: "release", repo, tag: s(n.name)! });
        }
      } else if (event === "repo:commit_status_updated" || event === "repo:commit_status_created") {
        const st = o(p.commit_status);
        const sha = s(o(st.commit).hash);
        if (sha && ["SUCCESSFUL", "FAILED", "STOPPED"].includes(s(st.state) ?? "")) actions.push({ kind: "ci", repo, sha });
      }
      break;
    }
    case "bitbucket_dc": {
      event = h("x-event-key");
      deliveryId = h("x-request-id") || bodyId;
      ping = event === "diagnostics:ping";
      const repo = id(o(p.repository).id);
      if (event === "repo:refs_changed") {
        for (const c of a(p.changes)) {
          const ref = o(c.ref);
          if (ref.type === "TAG" && c.type !== "DELETE" && s(ref.displayId)) actions.push({ kind: "release", repo, tag: s(ref.displayId)! });
        }
      }
      break;
    }
    case "gitea": {
      event = h("x-forgejo-event") || h("x-gitea-event");
      deliveryId = h("x-forgejo-delivery") || h("x-gitea-delivery") || bodyId;
      const repo = id(o(p.repository).id);
      if (event === "release" && ["published", "updated"].includes(s(p.action) ?? "")) {
        const r = o(p.release);
        if (r.draft !== true && s(r.tag_name))
          actions.push({ kind: "release", repo, tag: s(r.tag_name)!, name: s(r.name), providerReleaseId: id(r.id), isPrerelease: r.prerelease === true, htmlUrl: s(r.html_url) });
      } else if (event === "create" && p.ref_type === "tag" && s(p.ref)) {
        actions.push({ kind: "release", repo, tag: s(p.ref)! });
      } else if (event === "status" && ["success", "failure", "error"].includes(s(p.state) ?? "") && s(p.sha)) {
        actions.push({ kind: "ci", repo, sha: s(p.sha)! });
      }
      break;
    }
    case "azure_devops": {
      event = s(p.eventType) ?? "";
      deliveryId = s(p.id) ?? bodyId;
      const res = o(p.resource);
      if (event === "git.push") {
        const repo = s(o(res.repository).id) ?? "";
        for (const u of a(res.refUpdates)) {
          const tag = tagOf(s(u.name));
          if (tag && !ZERO.test(s(u.newObjectId) ?? "0")) actions.push({ kind: "release", repo, tag });
        }
      } else if (event === "build.complete") {
        const repo = s(o(res.repository).id) ?? "";
        const sha = s(res.sourceVersion);
        if (sha) actions.push({ kind: "ci", repo, sha });
      }
      break;
    }
    case "github": {
      event = h("x-github-event");
      deliveryId = h("x-github-delivery") || bodyId;
      ping = event === "ping";
      const repo = id(o(p.repository).id);
      if (event === "release" && ["published", "released", "prereleased", "created", "edited"].includes(s(p.action) ?? "")) {
        const r = o(p.release);
        if (r.draft !== true && s(r.tag_name))
          actions.push({ kind: "release", repo, tag: s(r.tag_name)!, name: s(r.name), providerReleaseId: id(r.id), isPrerelease: r.prerelease === true, htmlUrl: s(r.html_url) });
      } else if (event === "create" && p.ref_type === "tag" && s(p.ref)) {
        actions.push({ kind: "release", repo, tag: s(p.ref)! });
      } else if (event === "workflow_run" && p.action === "completed") {
        const sha = s(o(p.workflow_run).head_sha);
        if (sha) actions.push({ kind: "ci", repo, sha });
      } else if (event === "check_suite" && p.action === "completed") {
        const sha = s(o(p.check_suite).head_sha);
        if (sha) actions.push({ kind: "ci", repo, sha });
      }
      break;
    }
  }
  return {
    deliveryId: deliveryId.slice(0, 200),
    event: event.slice(0, 60) || "unknown",
    ping,
    actions: actions.filter((x) => x.repo && (x.kind !== "ci" || /^[0-9a-f]{40}$/.test(x.sha)) && (x.kind !== "release" || x.tag.length <= 128)),
  };
}
