// Webhooks that Relaseal creates and maintains on imported repositories, so customers
// never paste webhook URLs by hand. State is kept in repositories.metadata.webhook.
import "server-only";
import { and, eq, inArray, sql } from "drizzle-orm";
import { withOrg } from "../db/client";
import { providerConnections, repositories } from "../db/schema";
import { providerMeta } from "../providers/registry";
import { ProviderError } from "../providers/types";
import { ServiceError, type Actor } from "./core";
import { webhookSecretOf, webhookUrlFor } from "./connections";
import { providerFor } from "./source";
import type { ProviderFactory } from "./sync";
import { enqueue } from "../jobs/queue";
import { log } from "../log";

export interface WebhookState {
  status: "active" | "failed" | "unsupported" | "removed";
  id?: string;
  error?: string;
  at: string;
}

const MANAGED = ["token", "oauth"] as const;

async function setState(orgId: string, repositoryId: string, state: WebhookState) {
  await withOrg(orgId, (tx) =>
    tx
      .update(repositories)
      .set({ metadata: sql`${repositories.metadata} || ${JSON.stringify({ webhook: state })}::jsonb` })
      .where(eq(repositories.id, repositoryId)),
  );
}

/** Creates or updates the repository's webhook. Permission problems are recorded, not retried. */
export async function ensureRepositoryWebhook(orgId: string, repositoryId: string, factory: ProviderFactory = providerFor): Promise<WebhookState | null> {
  const row = await withOrg(orgId, async (tx) => {
    const [r] = await tx
      .select({ repo: repositories, conn: providerConnections })
      .from(repositories)
      .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
      .where(eq(repositories.id, repositoryId))
      .limit(1);
    return r ?? null;
  });
  if (!row) throw new ServiceError("Repository not found.", "not_found");
  const { repo, conn } = row;
  if (repo.status !== "active" || conn.status !== "active" || !(MANAGED as readonly string[]).includes(conn.mode) || !conn.manageWebhooks) return null;
  const at = new Date().toISOString();
  const url = webhookUrlFor(conn);
  if (!url.startsWith("https://")) {
    const state: WebhookState = { status: "failed", error: "This Relaseal deployment has no public https address (NEXT_PUBLIC_SITE_URL), so the code host cannot deliver webhooks.", at };
    await setState(orgId, repo.id, state);
    return state;
  }
  const client = factory(conn);
  if (!client.ensureWebhook) {
    const state: WebhookState = { status: "unsupported", at };
    await setState(orgId, repo.id, state);
    return state;
  }
  const secret = webhookSecretOf(conn);
  if (!secret) throw new ServiceError("Connection has no webhook secret.", "unavailable");
  let state: WebhookState;
  try {
    const r = await client.ensureWebhook({ owner: repo.owner, name: repo.name }, url, secret);
    state = { status: "active", id: r.id, at };
    log.info("webhook.managed", { repositoryId: repo.id, provider: conn.provider, created: r.created });
  } catch (e) {
    if (e instanceof ProviderError && e.retryable) throw e;
    const permission = e instanceof ProviderError && (e.status === 401 || e.status === 403 || e.status === 404);
    const meta = providerMeta(conn.provider);
    state = {
      status: "failed",
      error: permission
        ? `Relaseal could not create the webhook: ${meta?.webhookPermission ?? "the connection lacks permission to manage webhooks"}. Grant it and retry, or add the webhook manually.`
        : `Webhook could not be created: ${e instanceof Error ? e.message.slice(0, 200) : "unknown error"}`,
      at,
    };
  }
  await setState(orgId, repo.id, state);
  return state;
}

/** Re-applies webhooks for a connection (e.g. after the secret was rotated). */
export async function refreshConnectionWebhooks(actor: Actor, connectionId: string) {
  await withOrg(actor.orgId, async (tx) => {
    const repos = await tx
      .select({ id: repositories.id })
      .from(repositories)
      .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
      .where(and(eq(repositories.connectionId, connectionId), eq(repositories.status, "active"), eq(providerConnections.manageWebhooks, true), inArray(providerConnections.mode, [...MANAGED])));
    for (const r of repos) await enqueue(tx, actor.orgId, "repository.webhook", { repositoryId: r.id }, { dedupeKey: `hook:${r.id}` });
  });
}

/** Best effort: removes Relaseal's webhooks before a connection's credentials are wiped. */
export async function removeConnectionWebhooks(orgId: string, connectionId: string) {
  const rows = await withOrg(orgId, async (tx) => {
    const [conn] = await tx.select().from(providerConnections).where(eq(providerConnections.id, connectionId)).limit(1);
    if (!conn || !(MANAGED as readonly string[]).includes(conn.mode) || conn.status !== "active") return null;
    const repos = await tx
      .select({ id: repositories.id, owner: repositories.owner, name: repositories.name, metadata: repositories.metadata })
      .from(repositories)
      .where(and(eq(repositories.connectionId, connectionId), sql`${repositories.metadata}->'webhook'->>'status' = 'active'`))
      .limit(200);
    return { conn, repos };
  });
  if (!rows || !rows.repos.length) return 0;
  let client;
  try {
    client = providerFor(rows.conn);
  } catch {
    return 0;
  }
  if (!client.deleteWebhook) return 0;
  let removed = 0;
  const deadline = Date.now() + 20_000;
  for (const r of rows.repos) {
    if (Date.now() > deadline) break;
    const id = (r.metadata as { webhook?: WebhookState }).webhook?.id;
    if (!id) continue;
    try {
      await client.deleteWebhook({ owner: r.owner, name: r.name }, id);
      await setState(orgId, r.id, { status: "removed", at: new Date().toISOString() });
      removed++;
    } catch (e) {
      log.warn("webhook.remove_failed", { repositoryId: r.id, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return removed;
}
