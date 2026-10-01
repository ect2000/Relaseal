// Shared HTTP plumbing for source providers: error mapping, JSON, pagination guards and
// capped downloads that never forward credentials to another origin.
import { ProviderError, type NormalizedAsset } from "./types";
import { networkCall, readCapped, type Fetch } from "./github/provider";

export abstract class HttpProvider {
  protected readonly origin: string;
  constructor(
    protected readonly apiBase: string,
    protected readonly authHeader: string | null,
    protected readonly fetchImpl: Fetch,
    protected readonly service: string,
  ) {
    this.origin = new URL(apiBase).origin;
  }

  protected headers(extra: Record<string, string> = {}): Record<string, string> {
    return { Accept: "application/json", "User-Agent": "Relaseal", ...(this.authHeader ? { Authorization: this.authHeader } : {}), ...extra };
  }

  /** Requests a path under apiBase (or an absolute URL on the same origin). */
  protected async request(pathOrUrl: string, init: RequestInit & { allow404?: boolean } = {}): Promise<Response> {
    const url = pathOrUrl.startsWith("http") ? new URL(pathOrUrl) : new URL(this.apiBase + pathOrUrl);
    if (url.origin !== this.origin) throw new ProviderError(`Refusing cross-origin API request to ${url.host}`);
    const res = await networkCall(this.service, () =>
      this.fetchImpl(url, {
        ...init,
        headers: this.headers((init.headers as Record<string, string>) ?? {}),
        signal: init.signal ?? AbortSignal.timeout(20000),
        cache: "no-store",
        redirect: "manual",
      }),
    );
    if (res.status === 404 && init.allow404) return res;
    if (res.status >= 400) {
      if (res.status === 429) throw new ProviderError(`${this.service} rate limit reached; it will be retried.`, 429, true);
      if (res.status === 401) throw new ProviderError(`${this.service} rejected the credentials (expired or revoked token?).`, 401);
      if (res.status === 403) throw new ProviderError(`${this.service} denied access (the token lacks a required permission).`, 403);
      if (res.status === 404) throw new ProviderError(`Not found on ${this.service} (or not visible to this token).`, 404);
      throw new ProviderError(`${this.service} API error ${res.status}`, res.status, res.status >= 500);
    }
    if (res.status >= 300) throw new ProviderError(`${this.service} answered with a redirect (${res.status}); check the base URL.`, res.status);
    return res;
  }

  protected async json<T = Record<string, unknown>>(path: string, init: RequestInit & { allow404?: boolean } = {}): Promise<T> {
    return (await (await this.request(path, init)).json()) as T;
  }

  /**
   * Downloads with a byte cap, following at most three redirects. Credentials are sent
   * only to the provider's own origin, never to storage hosts.
   */
  protected async download(url: string, maxBytes: number): Promise<Uint8Array> {
    let target = new URL(url);
    for (let hop = 0; hop < 4; hop++) {
      if (target.protocol !== "https:" && target.origin !== this.origin) throw new ProviderError("Asset URL must use https");
      const sameOrigin = target.origin === this.origin;
      const res = await networkCall(`${this.service} asset storage`, () =>
        this.fetchImpl(target, {
          headers: sameOrigin ? this.headers({ Accept: "application/octet-stream" }) : { "User-Agent": "Relaseal" },
          signal: AbortSignal.timeout(60000),
          cache: "no-store",
          redirect: "manual",
        }),
      );
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get("location");
        if (!loc) throw new ProviderError("Redirect without location");
        target = new URL(loc, target);
        continue;
      }
      if (!res.ok) throw new ProviderError(`Asset download failed (${res.status})`, res.status, res.status >= 500);
      return readCapped(res, maxBytes);
    }
    throw new ProviderError("Too many redirects");
  }

  async downloadAsset(_ref: unknown, asset: NormalizedAsset, maxBytes: number): Promise<Uint8Array> {
    if (asset.sizeBytes > maxBytes) throw new ProviderError(`Asset larger than ${maxBytes} bytes`);
    return this.download(asset.downloadUrl, maxBytes);
  }
}

export const str = (v: unknown) => (typeof v === "string" ? v : null);
export const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
export const date = (v: unknown) => {
  const s = typeof v === "number" ? new Date(v) : typeof v === "string" ? new Date(v) : null;
  return s && !Number.isNaN(s.getTime()) ? s : null;
};
export const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
export const arr = (v: unknown): Record<string, unknown>[] => (Array.isArray(v) ? (v as Record<string, unknown>[]) : []);
export const enc = (s: string) => encodeURIComponent(s);

/**
 * Links reported by providers and CI systems (status target URLs can be set by anyone
 * who can post a commit status) are kept only when they are absolute http(s) URLs.
 */
export function webUrl(v: string | null | undefined): string | null {
  if (!v || v.length > 2048) return null;
  try {
    const u = new URL(v);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null;
  } catch {
    return null;
  }
}

/** Normalises CI states from different vendors to GitHub-style status/conclusion. */
export function ciState(raw: string | null): { status: string; conclusion: string | null } {
  const s = (raw ?? "").toLowerCase();
  if (["success", "successful", "succeeded", "passed"].includes(s)) return { status: "completed", conclusion: "success" };
  if (["failed", "failure", "error", "errored"].includes(s)) return { status: "completed", conclusion: "failure" };
  if (["canceled", "cancelled", "stopped"].includes(s)) return { status: "completed", conclusion: "cancelled" };
  if (["skipped", "manual"].includes(s)) return { status: "completed", conclusion: "skipped" };
  if (["partiallysucceeded", "partially_succeeded", "warning"].includes(s)) return { status: "completed", conclusion: "neutral" };
  return { status: "in_progress", conclusion: null };
}
