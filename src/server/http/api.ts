import "server-only";
import { NextResponse, after, type NextRequest } from "next/server";
import { authenticateApiToken, apiActor, type ApiPrincipal, type Scope } from "../services/api-tokens";
import { withinRateLimit } from "../auth/session";
import { productConfigured } from "../env";
import { ServiceError, type Actor } from "../services/core";
import { ProviderError } from "../providers/types";
import { drainJobs } from "../jobs/runner";
import { log } from "../log";

const STATUS: Record<ServiceError["code"], number> = { invalid: 400, not_found: 404, forbidden: 403, conflict: 409, unavailable: 503 };

export function apiError(status: number, error: string, message?: string) {
  return NextResponse.json({ error, ...(message ? { message } : {}) }, { status, headers: { "Cache-Control": "no-store" } });
}

/** Authenticates a public API request, checks scope and rate limit, maps errors to JSON. */
export async function handleApi(
  req: NextRequest,
  scope: Scope,
  fn: (p: ApiPrincipal, actor: Actor) => Promise<NextResponse | Record<string, unknown> | unknown[]>,
): Promise<NextResponse> {
  if (!productConfigured()) return apiError(503, "not_configured");
  const p = await authenticateApiToken(req.headers.get("authorization"));
  if (!p) return apiError(401, "unauthorized", "Provide a valid token: Authorization: Bearer rsl_…");
  if (!p.scopes.includes(scope)) return apiError(403, "insufficient_scope", `This endpoint requires the "${scope}" scope.`);
  if (!(await withinRateLimit(`api:${p.tokenId}`, 1000, 3600))) return apiError(429, "rate_limited", "1000 requests per hour per token.");
  try {
    const out = await fn(p, apiActor(p));
    if (scope === "write") after(() => drainJobs().catch((e) => log.error("jobs.drain_failed", { error: e })));
    return out instanceof NextResponse ? out : NextResponse.json(out, { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    if (e instanceof ServiceError) return apiError(STATUS[e.code], e.code, e.message);
    if (e instanceof ProviderError) return apiError(502, "provider_error", e.message);
    log.error("api.failed", { path: req.nextUrl.pathname, error: e });
    return apiError(500, "internal_error");
  }
}

/** Reads a request body with a hard byte cap (works for chunked uploads without Content-Length). */
export async function readBodyCapped(req: NextRequest, max: number): Promise<string> {
  const declared = req.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > max)) throw new ServiceError(`Body exceeds ${max} bytes.`);
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      throw new ServiceError(`Body exceeds ${max} bytes.`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
