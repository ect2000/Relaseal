// Per-connection webhooks for token connections (/api/webhooks/{provider}/{connection}).
// Each connection has its own secret, so a delivery can only affect repositories that
// were connected through that connection.
import "server-only";
import { and, eq, inArray } from "drizzle-orm";
import { systemDb } from "../db/client";
import { providerConnections, repositories, webhookDeliveries } from "../db/schema";
import { parseWebhook, verifyWebhook, type WebhookAction } from "../providers/webhooks";
import { providerMeta } from "../providers/registry";
import type { ProviderId } from "../providers/types";
import { webhookSecretOf } from "./connections";
import { deliveryKey, firstDelivery, queueRecollect, queueRelease } from "./webhook-routing";
import { log } from "../log";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type WebhookOutcome = { status: number; result: string; deliveryKey?: string };

export async function handleProviderWebhook(provider: string, connectionId: string, headers: Headers, raw: string): Promise<WebhookOutcome> {
  if (!providerMeta(provider) || !UUID.test(connectionId)) return { status: 404, result: "unknown endpoint" };
  const db = systemDb();
  const [conn] = await db
    .select()
    .from(providerConnections)
    .where(and(eq(providerConnections.id, connectionId), eq(providerConnections.provider, provider), inArray(providerConnections.mode, ["token", "oauth"]), eq(providerConnections.status, "active")))
    .limit(1);
  const secret = conn ? webhookSecretOf(conn) : null;
  if (!conn || !secret) return { status: 404, result: "unknown endpoint" };
  const pid = provider as ProviderId;
  if (!verifyWebhook(pid, secret, headers, raw)) {
    log.warn("webhook.bad_signature", { provider, connectionId });
    return { status: 401, result: "invalid signature" };
  }
  const parsed = parseWebhook(pid, headers, raw);
  if (!parsed) return { status: 400, result: "invalid payload" };
  if (parsed.ping) return { status: 200, result: "pong" };
  const key = deliveryKey(connectionId, parsed.deliveryId);
  if (!(await firstDelivery(provider, key, parsed.event))) return { status: 200, result: "duplicate" };
  if (!parsed.actions.length) return { status: 200, result: `ignored ${parsed.event}`, deliveryKey: key };
  try {
    return { ...(await apply(conn, provider, parsed.actions)), deliveryKey: key };
  } catch (e) {
    // Forget the delivery so the provider's retry is processed.
    await forgetProviderDelivery(key).catch(() => {});
    throw e;
  }
}

async function apply(conn: { id: string; organizationId: string }, provider: string, actions: WebhookAction[]): Promise<WebhookOutcome> {
  const db = systemDb();
  let releases = 0, recollect = 0, untracked = 0;
  for (const action of actions) {
    const targets = await db
      .select({ id: repositories.id, org: repositories.organizationId, productId: repositories.productId })
      .from(repositories)
      .where(and(eq(repositories.connectionId, conn.id), eq(repositories.externalId, action.repo), eq(repositories.status, "active")));
    if (!targets.length) {
      untracked++;
      continue;
    }
    for (const t of targets) {
      if (t.org !== conn.organizationId) continue; // defence in depth
      if (action.kind === "release") {
        await queueRelease(t, { tag: action.tag, name: action.name, providerReleaseId: action.providerReleaseId, isPrerelease: action.isPrerelease, htmlUrl: action.htmlUrl }, `${provider} webhook`);
        releases++;
      } else recollect += await queueRecollect(t, action.sha);
    }
  }
  if (!releases && !recollect) return { status: 200, result: untracked ? "ignored untracked repository" : "ignored no matching releases" };
  return { status: 200, result: `queued ${releases} release(s), ${recollect} re-collection(s)` };
}

export async function markProviderDelivery(key: string, detail: string) {
  await systemDb().update(webhookDeliveries).set({ status: "ignored", detail: detail.slice(0, 500) }).where(eq(webhookDeliveries.deliveryId, key));
}

export async function forgetProviderDelivery(key: string) {
  await systemDb().delete(webhookDeliveries).where(eq(webhookDeliveries.deliveryId, key));
}
