// Token connections to source providers (GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo,
// GitHub Enterprise Server). Tokens are verified against the provider before they are
// stored, sealed with AES-256-GCM, and never returned to a client.
import "server-only";
import { randomBytes } from "node:crypto";
import { and, eq, inArray, ne } from "drizzle-orm";
import { withOrg } from "../db/client";
import { providerConnections, repositories } from "../db/schema";
import { appSecret } from "../env";
import { open, seal } from "../crypto";
import { createSafeFetch, validateBaseUrl } from "../net/safe";
import { createProvider, providerMeta } from "../providers/registry";
import { ProviderError, type NormalizedRepository, type ProviderId } from "../providers/types";
import type { Fetch } from "../providers/github/provider";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, type Actor } from "./core";
import { providerFor } from "./source";
import { refreshConnectionWebhooks, removeConnectionWebhooks } from "./managed-webhooks";

export interface ConnectionDeps {
  fetchImpl?: Fetch;
}

export function webhookUrlFor(conn: { id: string; provider: string }) {
  return `${siteUrl()}/api/webhooks/${conn.provider}/${conn.id}`;
}

function normalizeToken(raw: string) {
  const token = raw.trim();
  if (token.length < 8 || token.length > 4096 || /\s/.test(token)) throw new ServiceError("Enter the access token exactly as issued (no spaces).");
  return token;
}

async function verifyToken(provider: ProviderId, baseUrl: string, token: string, deps: ConnectionDeps) {
  const client = createProvider(provider, baseUrl, token, deps.fetchImpl ?? createSafeFetch());
  try {
    return (await client.verify?.()) ?? { account: null };
  } catch (e) {
    if (e instanceof ProviderError) throw new ServiceError(`The provider did not accept this connection: ${e.message}`);
    const msg = e instanceof Error ? e.message : "";
    if (/non-public address/.test(msg)) throw new ServiceError("That host resolves to a private address. Self-hosted deployments can allow this with ALLOW_PRIVATE_PROVIDER_HOSTS=true.");
    throw new ServiceError("The server could not be reached. Check the URL and that it is reachable from the internet.");
  }
}

export async function createTokenConnection(
  actor: Actor,
  input: { provider: string; baseUrl?: string | null; token: string; label?: string | null; manageWebhooks?: boolean },
  deps: ConnectionDeps = {},
) {
  const meta = providerMeta(input.provider);
  if (!meta) throw new ServiceError("Unknown provider.");
  const rawBase = meta.baseUrlEditable ? input.baseUrl?.trim() || meta.defaultBaseUrl : meta.defaultBaseUrl;
  if (!rawBase) throw new ServiceError("Enter the server URL.");
  let base: string;
  try {
    const u = validateBaseUrl(rawBase);
    base = `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
  } catch (e) {
    throw new ServiceError(e instanceof Error ? e.message : "Invalid URL.");
  }
  const token = normalizeToken(input.token);
  const { account } = await verifyToken(meta.id, base, token, deps);
  const webhookSecret = randomBytes(24).toString("base64url");
  const host = new URL(base).host;
  const label = (input.label ?? "").trim().slice(0, 80) || `${meta.label} (${account ?? host})`;
  const row = await withOrg(actor.orgId, async (tx) => {
    const [c] = await tx
      .insert(providerConnections)
      .values({
        organizationId: actor.orgId,
        provider: meta.id,
        mode: "token",
        displayName: label,
        externalAccount: account,
        baseUrl: base,
        credentialsEnc: seal(token, appSecret()),
        webhookSecretEnc: seal(webhookSecret, appSecret()),
        lastVerifiedAt: new Date(),
        manageWebhooks: input.manageWebhooks ?? true,
        createdBy: actor.userId,
      })
      .returning({ id: providerConnections.id, provider: providerConnections.provider });
    await audit(tx, actor, "integration.connected", "provider_connection", c.id, { provider: meta.id, mode: "token", host, account });
    return c;
  });
  return { id: row.id, webhookSecret, webhookUrl: webhookUrlFor(row) };
}

/** Connections without secret material, for display. */
export async function listConnections(orgId: string) {
  return withOrg(orgId, (tx) =>
    tx
      .select({
        id: providerConnections.id,
        provider: providerConnections.provider,
        mode: providerConnections.mode,
        displayName: providerConnections.displayName,
        externalAccount: providerConnections.externalAccount,
        baseUrl: providerConnections.baseUrl,
        status: providerConnections.status,
        lastVerifiedAt: providerConnections.lastVerifiedAt,
        lastError: providerConnections.lastError,
        createdAt: providerConnections.createdAt,
        autoDiscover: providerConnections.autoDiscover,
        autoImport: providerConnections.autoImport,
        manageWebhooks: providerConnections.manageWebhooks,
        discoverFilter: providerConnections.discoverFilter,
      })
      .from(providerConnections)
      .where(ne(providerConnections.status, "removed"))
      .orderBy(providerConnections.createdAt),
  );
}

async function loadTokenConnection(orgId: string, id: string) {
  return withOrg(orgId, async (tx) => {
    const [c] = await tx
      .select()
      .from(providerConnections)
      .where(and(eq(providerConnections.id, id), inArray(providerConnections.mode, ["token", "oauth"]), ne(providerConnections.status, "removed")))
      .limit(1);
    if (!c) throw new ServiceError("Connection not found.", "not_found");
    return c;
  });
}

export async function updateConnectionToken(actor: Actor, id: string, rawToken: string, deps: ConnectionDeps = {}) {
  const c = await loadTokenConnection(actor.orgId, id);
  if (c.mode !== "token") throw new ServiceError("This connection uses OAuth; reconnect it to authorize again.");
  const token = normalizeToken(rawToken);
  const { account } = await verifyToken(c.provider as ProviderId, c.baseUrl!, token, deps);
  await withOrg(actor.orgId, async (tx) => {
    await tx
      .update(providerConnections)
      .set({ credentialsEnc: seal(token, appSecret()), externalAccount: account, lastVerifiedAt: new Date(), lastError: null, status: "active" })
      .where(eq(providerConnections.id, id));
    await audit(tx, actor, "integration.token_rotated", "provider_connection", id, { provider: c.provider, account });
  });
}

export async function rotateWebhookSecret(actor: Actor, id: string) {
  const c = await loadTokenConnection(actor.orgId, id);
  const secret = randomBytes(24).toString("base64url");
  await withOrg(actor.orgId, async (tx) => {
    await tx.update(providerConnections).set({ webhookSecretEnc: seal(secret, appSecret()) }).where(eq(providerConnections.id, id));
    await audit(tx, actor, "integration.webhook_secret_rotated", "provider_connection", id, { provider: c.provider });
  });
  await refreshConnectionWebhooks(actor, id);
  return { webhookSecret: secret, webhookUrl: webhookUrlFor(c) };
}

/** Disconnects: stops syncing and webhooks. Evidence already captured is kept. */
export async function disconnectConnection(actor: Actor, id: string) {
  await removeConnectionWebhooks(actor.orgId, id).catch(() => 0);
  await withOrg(actor.orgId, async (tx) => {
    const [c] = await tx
      .update(providerConnections)
      .set({ status: "removed", credentialsEnc: null, webhookSecretEnc: null })
      .where(and(eq(providerConnections.id, id), inArray(providerConnections.mode, ["token", "oauth"])))
      .returning({ id: providerConnections.id, provider: providerConnections.provider });
    if (!c) throw new ServiceError("Connection not found.", "not_found");
    await tx.update(repositories).set({ status: "disconnected" }).where(eq(repositories.connectionId, id));
    await audit(tx, actor, "integration.disconnected", "provider_connection", id, { provider: c.provider });
  });
}

/** Repositories visible to a token connection, for the repository picker. */
export async function browseRepositories(orgId: string, connectionId: string, query: string): Promise<NormalizedRepository[]> {
  const c = await loadTokenConnection(orgId, connectionId);
  if (c.status !== "active") throw new ServiceError("This connection is not active.", "unavailable");
  const client = providerFor(c);
  if (!client.listRepositories) return [];
  try {
    return await client.listRepositories(query.trim().slice(0, 100), 50);
  } catch (e) {
    if (e instanceof ProviderError) {
      await recordCredentialError(orgId, connectionId, e);
      throw new ServiceError(e.message, "unavailable");
    }
    throw e;
  }
}

/** Surfaces rejected credentials on the connection (Settings shows them). */
export async function recordCredentialError(orgId: string, connectionId: string, e: unknown) {
  if (!(e instanceof ProviderError) || (e.status !== 401 && e.status !== 403)) return;
  await withOrg(orgId, (tx) =>
    tx.update(providerConnections).set({ lastError: e.message.slice(0, 300) }).where(and(eq(providerConnections.id, connectionId), inArray(providerConnections.mode, ["token", "oauth"]))),
  );
}

/** Webhook secret for verification (server-side only). */
export function webhookSecretOf(conn: { webhookSecretEnc: string | null }) {
  return conn.webhookSecretEnc ? open(conn.webhookSecretEnc, appSecret()) : null;
}
