// Error reporting to Sentry (or any Sentry-compatible endpoint, e.g. GlitchTip) through
// the envelope HTTP API — no SDK. Enabled by SENTRY_DSN. Context is redacted by the caller
// (log.ts); this module never throws and never blocks the request path.
import { randomUUID } from "node:crypto";

interface Dsn {
  url: string;
  key: string;
  raw: string;
}

let parsed: Dsn | null | undefined;
let windowStart = 0;
let sentInWindow = 0;
const MAX_PER_MINUTE = 30;

function dsn(): Dsn | null {
  if (parsed !== undefined) return parsed;
  const raw = process.env.SENTRY_DSN;
  try {
    if (!raw) return (parsed = null);
    const u = new URL(raw);
    const project = u.pathname.replace(/^\/+|\/+$/g, "");
    if (u.protocol !== "https:" || !u.username || !/^\d+$/.test(project.split("/").pop() ?? "")) return (parsed = null);
    const prefix = project.split("/").slice(0, -1).join("/");
    parsed = { url: `${u.origin}/${prefix ? `${prefix}/` : ""}api/${project.split("/").pop()}/envelope/`, key: u.username, raw };
  } catch {
    parsed = null;
  }
  return parsed;
}

function frames(stack: string | undefined) {
  if (!stack) return undefined;
  return stack
    .split("\n")
    .slice(1, 40)
    .map((l) => /at (?:(.+?) )?\(?(.+?):(\d+):(\d+)\)?$/.exec(l.trim()))
    .filter((m): m is RegExpExecArray => !!m)
    .map((m) => ({ function: m[1] ?? "?", filename: m[2], lineno: Number(m[3]), colno: Number(m[4]), in_app: !m[2].includes("node_modules") }))
    .reverse();
}

export function monitoringEnabled() {
  return dsn() !== null;
}

/** Sends an error event (best effort, rate-limited, 3 s timeout). */
export function reportError(error: unknown, context: Record<string, unknown> = {}) {
  const d = dsn();
  if (!d) return;
  const now = Date.now();
  if (now - windowStart > 60_000) {
    windowStart = now;
    sentInWindow = 0;
  }
  if (++sentInWindow > MAX_PER_MINUTE) return;
  const err = error instanceof Error ? error : new Error(typeof error === "string" ? error : JSON.stringify(error ?? "error").slice(0, 500));
  const eventId = randomUUID().replace(/-/g, "");
  const event = {
    event_id: eventId,
    timestamp: now / 1000,
    platform: "node",
    level: "error",
    environment: process.env.VERCEL_ENV ?? process.env.NODE_ENV ?? "production",
    release: process.env.VERCEL_GIT_COMMIT_SHA ?? process.env.RELASEAL_VERSION ?? undefined,
    server_name: process.env.HOSTNAME ?? undefined,
    exception: { values: [{ type: err.name, value: err.message.slice(0, 2000), stacktrace: { frames: frames(err.stack) } }] },
    extra: context,
  };
  const body = `${JSON.stringify({ event_id: eventId, sent_at: new Date(now).toISOString(), dsn: d.raw })}\n${JSON.stringify({ type: "event" })}\n${JSON.stringify(event)}\n`;
  fetch(d.url, {
    method: "POST",
    headers: { "Content-Type": "application/x-sentry-envelope", "X-Sentry-Auth": `Sentry sentry_version=7, sentry_key=${d.key}, sentry_client=relaseal/1.0` },
    body,
    signal: AbortSignal.timeout(3000),
  }).catch(() => {});
}
