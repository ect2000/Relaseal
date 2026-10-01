// OAuth 2.0 apps for one-click code-host connections. Each provider is enabled by
// setting its client id and secret on the deployment (see docs/PROVIDERS.md).
import { createHash, randomBytes } from "node:crypto";
import { env } from "../env";
import { ProviderError, type ProviderId } from "../providers/types";
import type { Fetch } from "../providers/github/provider";

export interface OAuthApp {
  provider: ProviderId;
  label: string;
  /** Code host the tokens are for; null when the customer supplies it (Azure DevOps organization URL). */
  baseUrl: string | null;
  authorizeUrl: string;
  tokenUrl: string;
  clientId: string;
  clientSecret: string;
  pkce: boolean;
  /** Client authentication at the token endpoint: HTTP Basic instead of body parameters. */
  basicAuth: boolean;
  scope: (hooks: boolean) => string | null;
  /** What the "create webhooks automatically" option implies for this provider. */
  hooksNote: string;
}

export interface OAuthTokens {
  access: string;
  refresh: string | null;
  /** Epoch milliseconds; null when the token does not expire. */
  expiresAt: number | null;
  scope: string | null;
}

const AZURE_DEVOPS_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798";

export function oauthApps(): OAuthApp[] {
  const e = env();
  const apps: OAuthApp[] = [];
  if (e.GITLAB_OAUTH_CLIENT_ID && e.GITLAB_OAUTH_CLIENT_SECRET) {
    const base = e.GITLAB_OAUTH_URL.replace(/\/+$/, "");
    apps.push({
      provider: "gitlab",
      label: base === "https://gitlab.com" ? "GitLab" : `GitLab (${new URL(base).host})`,
      baseUrl: base,
      authorizeUrl: `${base}/oauth/authorize`,
      tokenUrl: `${base}/oauth/token`,
      clientId: e.GITLAB_OAUTH_CLIENT_ID,
      clientSecret: e.GITLAB_OAUTH_CLIENT_SECRET,
      pkce: true,
      basicAuth: false,
      scope: (hooks) => (hooks ? "api read_user" : "read_api read_user"),
      hooksNote: "GitLab requires the api scope to create webhooks; without it Relaseal only reads.",
    });
  }
  if (e.BITBUCKET_OAUTH_CLIENT_ID && e.BITBUCKET_OAUTH_CLIENT_SECRET)
    apps.push({
      provider: "bitbucket",
      label: "Bitbucket Cloud",
      baseUrl: "https://bitbucket.org",
      authorizeUrl: "https://bitbucket.org/site/oauth2/authorize",
      tokenUrl: "https://bitbucket.org/site/oauth2/access_token",
      clientId: e.BITBUCKET_OAUTH_CLIENT_ID,
      clientSecret: e.BITBUCKET_OAUTH_CLIENT_SECRET,
      pkce: false,
      basicAuth: true,
      // Bitbucket scopes are fixed on the OAuth consumer.
      scope: () => null,
      hooksNote: "Webhooks are created when the Relaseal consumer has the Webhooks permission and you are a repository admin.",
    });
  if (e.AZURE_OAUTH_CLIENT_ID && e.AZURE_OAUTH_CLIENT_SECRET) {
    const tenant = e.AZURE_OAUTH_TENANT;
    apps.push({
      provider: "azure_devops",
      label: "Azure DevOps",
      baseUrl: null,
      authorizeUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
      tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
      clientId: e.AZURE_OAUTH_CLIENT_ID,
      clientSecret: e.AZURE_OAUTH_CLIENT_SECRET,
      pkce: true,
      basicAuth: false,
      scope: () => `${AZURE_DEVOPS_RESOURCE}/.default offline_access`,
      hooksNote: "Service hooks are created when you are a project administrator.",
    });
  }
  if (e.GITEA_OAUTH_CLIENT_ID && e.GITEA_OAUTH_CLIENT_SECRET) {
    const base = e.GITEA_OAUTH_URL.replace(/\/+$/, "");
    apps.push({
      provider: "gitea",
      label: base === "https://codeberg.org" ? "Codeberg" : `Gitea (${new URL(base).host})`,
      baseUrl: base,
      authorizeUrl: `${base}/login/oauth/authorize`,
      tokenUrl: `${base}/login/oauth/access_token`,
      clientId: e.GITEA_OAUTH_CLIENT_ID,
      clientSecret: e.GITEA_OAUTH_CLIENT_SECRET,
      pkce: true,
      basicAuth: false,
      scope: (hooks) => (hooks ? "read:user read:repository write:repository" : "read:user read:repository"),
      hooksNote: "Creating webhooks requires write:repository and repository admin rights.",
    });
  }
  return apps;
}

export function oauthApp(provider: string): OAuthApp | null {
  return oauthApps().find((a) => a.provider === provider) ?? null;
}

export function pkcePair() {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

export function buildAuthorizeUrl(app: OAuthApp, p: { state: string; redirectUri: string; challenge: string; hooks: boolean }) {
  const u = new URL(app.authorizeUrl);
  u.searchParams.set("client_id", app.clientId);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("redirect_uri", p.redirectUri);
  u.searchParams.set("state", p.state);
  const scope = app.scope(p.hooks);
  if (scope) u.searchParams.set("scope", scope);
  if (app.pkce) {
    u.searchParams.set("code_challenge", p.challenge);
    u.searchParams.set("code_challenge_method", "S256");
  }
  if (app.provider === "azure_devops") u.searchParams.set("prompt", "select_account");
  return u.toString();
}

async function tokenRequest(app: OAuthApp, params: Record<string, string>, fetchImpl: Fetch): Promise<OAuthTokens> {
  const body = new URLSearchParams(params);
  const headers: Record<string, string> = { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "Relaseal" };
  if (app.basicAuth) headers.Authorization = `Basic ${Buffer.from(`${app.clientId}:${app.clientSecret}`).toString("base64")}`;
  else {
    body.set("client_id", app.clientId);
    body.set("client_secret", app.clientSecret);
  }
  let res: Response;
  try {
    res = await fetchImpl(app.tokenUrl, { method: "POST", headers, body: body.toString(), signal: AbortSignal.timeout(20000), cache: "no-store", redirect: "manual" });
  } catch {
    throw new ProviderError(`${app.label} could not be reached to complete the authorization.`, undefined, true);
  }
  const text = await res.text();
  let json: Record<string, unknown> = {};
  try {
    json = JSON.parse(text);
  } catch {
    /* non-JSON error page */
  }
  if (!res.ok || typeof json.access_token !== "string") {
    const reason = typeof json.error === "string" ? json.error.replace(/[^a-z_]/gi, "").slice(0, 40) : `HTTP ${res.status}`;
    throw new ProviderError(`${app.label} refused the authorization (${reason}).`, res.status === 400 || res.status === 401 ? 401 : res.status, res.status >= 500);
  }
  const expiresIn = Number(json.expires_in);
  return {
    access: json.access_token,
    refresh: typeof json.refresh_token === "string" ? json.refresh_token : null,
    expiresAt: Number.isFinite(expiresIn) && expiresIn > 0 ? Date.now() + expiresIn * 1000 : null,
    scope: typeof json.scope === "string" ? json.scope : typeof json.scopes === "string" ? json.scopes : null,
  };
}

export function exchangeCode(app: OAuthApp, code: string, redirectUri: string, verifier: string, fetchImpl: Fetch) {
  const params: Record<string, string> = { grant_type: "authorization_code", code, redirect_uri: redirectUri };
  if (app.pkce) params.code_verifier = verifier;
  const scope = app.provider === "azure_devops" ? app.scope(false) : null;
  if (scope) params.scope = scope;
  return tokenRequest(app, params, fetchImpl);
}

export function refreshTokens(app: OAuthApp, refresh: string, redirectUri: string, fetchImpl: Fetch) {
  const params: Record<string, string> = { grant_type: "refresh_token", refresh_token: refresh, redirect_uri: redirectUri };
  const scope = app.provider === "azure_devops" ? app.scope(false) : null;
  if (scope) params.scope = scope;
  return tokenRequest(app, params, fetchImpl);
}
