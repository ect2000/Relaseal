// GitHub App authentication: app JWT (RS256), installation access tokens, OAuth code
// exchange for installation-ownership verification, and webhook signature checks.
// Installation tokens live only in process memory and are never logged or persisted.
import { createHmac, createSign, timingSafeEqual } from "node:crypto";
import { GITHUB_API, type Fetch } from "./provider";
import { ProviderError } from "../types";

const b64url = (b: Buffer | string) => Buffer.from(b).toString("base64url");

export function appJwt(appId: string, privateKeyPem: string, now = Math.floor(Date.now() / 1000)): string {
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  // iat backdated 60 s for clock drift; GitHub allows at most 10 minutes.
  const payload = b64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: appId }));
  const signer = createSign("RSA-SHA256");
  signer.update(`${header}.${payload}`);
  const key = privateKeyPem.includes("\\n") ? privateKeyPem.replace(/\\n/g, "\n") : privateKeyPem;
  return `${header}.${payload}.${b64url(signer.sign(key))}`;
}

const tokenCache = new Map<number, { token: string; expiresAt: number }>();

export async function installationToken(
  cfg: { appId: string; privateKey: string },
  installationId: number,
  fetchImpl: Fetch = fetch,
): Promise<string> {
  const cached = tokenCache.get(installationId);
  if (cached && cached.expiresAt - Date.now() > 5 * 60_000) return cached.token;
  const res = await fetchImpl(`${GITHUB_API}/app/installations/${installationId}/access_tokens`, {
    method: "POST",
    headers: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Relaseal",
      Authorization: `Bearer ${appJwt(cfg.appId, cfg.privateKey)}`,
    },
    signal: AbortSignal.timeout(15000),
    cache: "no-store",
  });
  if (!res.ok) throw new ProviderError(`Could not obtain installation token (${res.status})`, res.status, res.status >= 500);
  const body = (await res.json()) as { token: string; expires_at: string };
  tokenCache.set(installationId, { token: body.token, expiresAt: Date.parse(body.expires_at) });
  return body.token;
}

/**
 * Verifies that the user completing the installation flow controls the installation:
 * a personal account must be their own, an organization must have them as an active
 * admin. Seeing an installation (e.g. as a collaborator) is not enough. This prevents
 * attaching someone else's installation_id via a crafted callback URL. The user token
 * is used for these checks only and discarded.
 */
export async function userCanAccessInstallation(
  cfg: { clientId: string; clientSecret: string },
  code: string,
  installationId: number,
  fetchImpl: Fetch = fetch,
): Promise<{ ok: boolean; account: string | null; reason?: string }> {
  const tokenRes = await fetchImpl("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "Relaseal" },
    body: JSON.stringify({ client_id: cfg.clientId, client_secret: cfg.clientSecret, code }),
    signal: AbortSignal.timeout(15000),
    cache: "no-store",
  });
  const tokenBody = (await tokenRes.json().catch(() => ({}))) as { access_token?: string };
  if (!tokenRes.ok || !tokenBody.access_token) return { ok: false, account: null, reason: "oauth" };
  const get = (path: string) =>
    fetchImpl(`${GITHUB_API}${path}`, {
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Relaseal",
        Authorization: `Bearer ${tokenBody.access_token}`,
      },
      signal: AbortSignal.timeout(15000),
      cache: "no-store",
    });
  const [userRes, instRes] = await Promise.all([get("/user"), get("/user/installations?per_page=100")]);
  if (!userRes.ok || !instRes.ok) return { ok: false, account: null, reason: "lookup" };
  const user = (await userRes.json()) as { login?: string };
  const body = (await instRes.json()) as { installations?: { id: number; account?: { login?: string; type?: string } }[] };
  const match = body.installations?.find((i) => i.id === installationId);
  const login = match?.account?.login ?? null;
  if (!match || !login) return { ok: false, account: null, reason: "not_visible" };
  if (match.account?.type === "User") return { ok: login === user.login, account: login, reason: "not_owner" };
  const mem = await get(`/user/memberships/orgs/${encodeURIComponent(login)}`);
  if (!mem.ok) return { ok: false, account: login, reason: "not_admin" };
  const m = (await mem.json()) as { role?: string; state?: string };
  return { ok: m.role === "admin" && m.state === "active", account: login, reason: "not_admin" };
}

/** Current state of an installation, read with the app JWT (used to re-verify webhooks). */
export async function installationState(
  cfg: { appId: string; privateKey: string },
  installationId: number,
  fetchImpl: Fetch = fetch,
): Promise<"active" | "suspended" | "removed"> {
  const res = await fetchImpl(`${GITHUB_API}/app/installations/${installationId}`, {
    headers: {
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Relaseal",
      Authorization: `Bearer ${appJwt(cfg.appId, cfg.privateKey)}`,
    },
    signal: AbortSignal.timeout(15000),
    cache: "no-store",
  });
  if (res.status === 404) return "removed";
  if (!res.ok) throw new ProviderError(`Installation lookup failed (${res.status})`, res.status, true);
  const body = (await res.json()) as { suspended_at?: string | null };
  return body.suspended_at ? "suspended" : "active";
}

/** Constant-time check of X-Hub-Signature-256 over the raw request body. */
export function verifyWebhookSignature(secret: string, rawBody: string | Buffer, header: string | null): boolean {
  if (!header || !header.startsWith("sha256=")) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(rawBody).digest("hex"), "utf8");
  const given = Buffer.from(header.slice(7), "utf8");
  return given.length === expected.length && timingSafeEqual(given, expected);
}
