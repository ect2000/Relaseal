// Structured JSON logging. Values under sensitive keys are redacted recursively. Errors are
// also reported to Sentry when SENTRY_DSN is set.
import { reportError } from "./monitoring";
const SENSITIVE = /token|secret|password|authorization|cookie|private|api[-_]?key/i;

function redact(value: unknown, depth = 0): unknown {
  if (depth > 6 || value === null || typeof value !== "object") return value;
  if (value instanceof Error) return { name: value.name, message: value.message };
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) out[k] = SENSITIVE.test(k) ? "[redacted]" : redact(v, depth + 1);
  return out;
}

type Level = "debug" | "info" | "warn" | "error";
function emit(level: Level, event: string, fields: Record<string, unknown> = {}) {
  if (level === "debug" && process.env.LOG_LEVEL !== "debug") return;
  const line = JSON.stringify({ ts: new Date().toISOString(), level, event, ...(redact(fields) as object) });
  if (level === "error" || level === "warn") console.error(line);
  else console.log(line);
}

export const log = {
  debug: (e: string, f?: Record<string, unknown>) => emit("debug", e, f),
  info: (e: string, f?: Record<string, unknown>) => emit("info", e, f),
  warn: (e: string, f?: Record<string, unknown>) => emit("warn", e, f),
  error: (e: string, f?: Record<string, unknown>) => {
    emit("error", e, f);
    const err = f?.error;
    reportError(err instanceof Error ? err : new Error(typeof err === "string" ? `${e}: ${err}` : e), { event: e, ...(redact(f ?? {}) as Record<string, unknown>) });
  },
};

export const _redactForTest = redact;
