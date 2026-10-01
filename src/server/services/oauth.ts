// OAuth connections: state handling, connection storage and token refresh.
import "server-only";
import { randomBytes } from "node:crypto";
import { and, eq, sql } from "drizzle-orm";
import { withOrg } from "../db/client";
import { providerConnections } from "../db/schema";
import { appSecret } from "../env";
import { open, seal } from "../crypto";
import { createSafeFetch } from "../net/safe";
import { oauthApp, refreshTokens, type OAuthApp, type OAuthTokens } from "../oauth/apps";
import { ProviderError, type OAuthCredential } from "../providers/types";
import type { Fetch } from "../providers/github/provider";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, type Actor } from "./core";
import { log } from "../log";

export interface OAuthState {
  org: string;
  user: string;
  provider: string;
  /** Code host (Azure DevOps organization URL, or the app's base URL). */
  base: string;
  hooks: boolean;
  verifier: string;
  nonce: string;
  exp: number;
}

export const OAUTH_COOKIE = "rs_oauth";

export function oauthRedirectUri(provider: string) {
  return `${siteUrl()}/api/integrations/oauth/${provider}/callback`;
}

/** The state parameter is sealed (confidential PKCE verifier) and bound to a browser nonce cookie. */
export function sealState(s: Omit<OAuthState, "nonce" | "exp">): { state: string; nonce: string } {
  const nonce = randomBytes(16).toString("base64url");
  return { state: seal(JSON.stringify({ ...s, nonce, exp: Date.now() + 10 * 60_000 }), `${appSecret()}:oauth-state`), nonce };
}

export function openState(state: string | null, nonce: string | null): OAuthState | null {
  if (!state || !nonce || state.length > 4000) return null;
  try {
    const s = JSON.parse(open(state, `${appSecret()}:oauth-state`)) as OAuthState;
    return s.exp > Date.now() && s.nonce === nonce ? s : null;
  } catch {
    return null;
  }
}

interface StoredTokens extends OAuthTokens {
  t: "oauth";
}

const sealTokens = (t: OAuthTokens) => seal(JSON.stringify({ t: "oauth", ...t } satisfies StoredTokens), appSecret());
function openTokens(box: string): StoredTokens {
  const v = JSON.parse(open(box, appSecret())) as StoredTokens;
  if (v.t !== "oauth" || typeof v.access !== "string") throw new Error("Not an OAuth credential");
  return v;
}

/** Saves an authorized connection; re-authorizing the same account updates it in place. */
export async function saveOAuthConnection(
  actor: Actor,
  input: { app: OAuthApp; baseUrl: string; tokens: OAuthTokens; account: string | null; hooks: boolean },
) {
  const { app, baseUrl, tokens, account, hooks } = input;
  return withOrg(actor.orgId, async (tx) => {
    const [existing] = await tx
      .select({ id: providerConnections.id })
      .from(providerConnections)
      .where(and(eq(providerConnections.provider, app.provider), eq(providerConnections.mode, "oauth"), eq(providerConnections.baseUrl, baseUrl), eq(providerConnections.status, "active"), account ? eq(providerConnections.externalAccount, account) : sql`false`))
      .limit(1);
    if (existing) {
      await tx
        .update(providerConnections)
        .set({ credentialsEnc: sealTokens(tokens), lastVerifiedAt: new Date(), lastError: null, manageWebhooks: hooks })
        .where(eq(providerConnections.id, existing.id));
      await audit(tx, actor, "integration.reauthorized", "provider_connection", existing.id, { provider: app.provider, account });
      return { id: existing.id, created: false };
    }
    const host = new URL(baseUrl).host;
    const [c] = await tx
      .insert(providerConnections)
      .values({
        organizationId: actor.orgId,
        provider: app.provider,
        mode: "oauth",
        displayName: `${app.label.replace(/ \(.*\)$/, "")} (${account ?? host})`.slice(0, 80),
        externalAccount: account,
        baseUrl,
        credentialsEnc: sealTokens(tokens),
        webhookSecretEnc: seal(randomBytes(24).toString("base64url"), appSecret()),
        lastVerifiedAt: new Date(),
        manageWebhooks: hooks,
        createdBy: actor.userId,
      })
      .returning({ id: providerConnections.id });
    await audit(tx, actor, "integration.connected", "provider_connection", c.id, { provider: app.provider, mode: "oauth", host, account, hooks });
    return { id: c.id, created: true };
  });
}

/** Short-lived token held in memory only for the authorization callback (identity check). */
export function staticCredential(access: string): OAuthCredential {
  return { bearer: async () => access };
}

/**
 * Access token for a stored OAuth connection. Refreshes shortly before expiry under a
 * row lock, so concurrent jobs never spend the same (rotating) refresh token twice.
 */
export function oauthCredential(conn: { id: string; organizationId: string; provider: string; credentialsEnc: string }, fetchImpl: Fetch = createSafeFetch()): OAuthCredential {
  let current: StoredTokens | null = null;
  return {
    async bearer() {
      current ??= openTokens(conn.credentialsEnc);
      if (!current.expiresAt || current.expiresAt - Date.now() > 120_000) return current.access;
      current = await refreshLocked(conn, fetchImpl);
      return current.access;
    },
  };
}

async function refreshLocked(conn: { id: string; organizationId: string; provider: string }, fetchImpl: Fetch): Promise<StoredTokens> {
  const app = oauthApp(conn.provider);
  const outcome = await withOrg(conn.organizationId, async (tx): Promise<StoredTokens | { error: string }> => {
    const rows = (await tx.execute(sql`select credentials_enc from relaseal.provider_connections where id = ${conn.id} for update`)) as unknown as { credentials_enc: string | null }[];
    if (!rows[0]?.credentials_enc) return { error: "This connection was removed." };
    const stored = openTokens(rows[0].credentials_enc);
    // Another worker refreshed while we waited for the lock.
    if (!stored.expiresAt || stored.expiresAt - Date.now() > 120_000) return stored;
    if (!app) return { error: "OAuth for this provider is no longer configured on this deployment. Reconnect with an access token." };
    if (!stored.refresh) return { error: "The authorization expired. Reconnect this integration." };
    let next: OAuthTokens;
    try {
      next = await refreshTokens(app, stored.refresh, oauthRedirectUri(conn.provider), fetchImpl);
    } catch (e) {
      if (e instanceof ProviderError && e.retryable) throw e;
      log.warn("oauth.refresh_failed", { connectionId: conn.id, provider: conn.provider, error: e instanceof Error ? e.message : String(e) });
      return { error: "The authorization was revoked or expired. Reconnect this integration." };
    }
    const merged: OAuthTokens = { ...next, refresh: next.refresh ?? stored.refresh };
    await tx.update(providerConnections).set({ credentialsEnc: sealTokens(merged), lastError: null }).where(eq(providerConnections.id, conn.id));
    return { t: "oauth", ...merged };
  });
  if ("error" in outcome) {
    await withOrg(conn.organizationId, (tx) => tx.update(providerConnections).set({ lastError: outcome.error }).where(eq(providerConnections.id, conn.id)));
    throw new ProviderError(outcome.error, 401);
  }
  return outcome;
}

export function assertOAuthBase(provider: string, raw: string): string {
  if (provider !== "azure_devops") throw new ServiceError("Unexpected organization URL.");
  let u: URL;
  try {
    u = new URL(raw.trim().replace(/\/+$/, ""));
  } catch {
    throw new ServiceError("Enter your Azure DevOps organization URL, e.g. https://dev.azure.com/acme.");
  }
  const devAzure = u.hostname === "dev.azure.com" && /^\/[A-Za-z0-9][A-Za-z0-9-]{0,49}$/.test(u.pathname);
  const legacy = /^[a-z0-9][a-z0-9-]{0,49}\.visualstudio\.com$/i.test(u.hostname) && (u.pathname === "/" || u.pathname === "");
  if (u.protocol !== "https:" || u.username || u.search || !(devAzure || legacy))
    throw new ServiceError("Enter your Azure DevOps organization URL, e.g. https://dev.azure.com/acme.");
  return `${u.origin}${devAzure ? u.pathname : ""}`;
}
