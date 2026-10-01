// Outbound events (transactional outbox) and signed webhook delivery.
import { createHmac, randomBytes } from "node:crypto";
import { BlockList, isIP } from "node:net";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request } from "node:https";
import { and, desc, eq, sql } from "drizzle-orm";
import { withOrg, type Tx } from "../db/client";
import { outboundEvents, webhookDeliveriesOut, webhookEndpoints } from "../db/schema";
import { appSecret, env } from "../env";
import { NOTIFY_EVENTS } from "../notify/events";
import { open, seal } from "../crypto";
import { enqueue } from "../jobs/queue";
import { ProviderError } from "../providers/types";
import { audit, ServiceError, type Actor } from "./core";

export const EVENT_TYPES = [
  "release.created",
  "release.approved",
  "vulnerability.detected",
  "vulnerability.decision_recorded",
  "incident.created",
  "incident.deadline_approaching",
  "support_period.expiring",
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

const emailConfigured = () => !!(env().RESEND_API_KEY && env().EMAIL_FROM);

/** Records an event and queues a delivery per subscribed endpoint, in the caller's transaction. */
export async function emitEvent(tx: Tx, orgId: string, type: EventType, payload: Record<string, unknown>, dedupeKey?: string) {
  const [ev] = await tx
    .insert(outboundEvents)
    .values({ organizationId: orgId, type, payload, dedupeKey: dedupeKey ?? null })
    .onConflictDoNothing()
    .returning({ id: outboundEvents.id });
  if (!ev) return;
  if (NOTIFY_EVENTS.has(type) && emailConfigured()) await enqueue(tx, orgId, "notify.email", { eventId: ev.id }, { dedupeKey: `mail:${ev.id}` });
  const endpoints = await tx
    .select({ id: webhookEndpoints.id })
    .from(webhookEndpoints)
    .where(and(eq(webhookEndpoints.active, true), sql`${type} = any(${webhookEndpoints.events})`));
  for (const e of endpoints) {
    const [d] = await tx.insert(webhookDeliveriesOut).values({ organizationId: orgId, endpointId: e.id, eventId: ev.id }).returning({ id: webhookDeliveriesOut.id });
    await enqueue(tx, orgId, "webhook.deliver", { deliveryId: d.id }, { dedupeKey: `wh:${d.id}` });
  }
}

// ───────────────────────── SSRF-safe destination checks ─────────────────────────

const blocked = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 3]] as const)
  blocked.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [["::", 96], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["2001::", 32], ["2001:db8::", 32], ["2002::", 16], ["100::", 64]] as const)
  blocked.addSubnet(net, bits, "ipv6");

export function isPublicAddress(address: string): boolean {
  const fam = isIP(address);
  if (fam === 4) return !blocked.check(address, "ipv4");
  if (fam === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
    if (mapped) return !blocked.check(mapped[1], "ipv4");
    return !blocked.check(address, "ipv6");
  }
  return false;
}

export function validateWebhookUrl(raw: string): URL {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new ServiceError("Enter a valid URL.");
  }
  if (u.protocol !== "https:") throw new ServiceError("Webhook URLs must use https.");
  if (u.username || u.password) throw new ServiceError("Credentials in the URL are not allowed.");
  if (u.port && u.port !== "443") throw new ServiceError("Only the default https port is allowed.");
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (isIP(host) && !isPublicAddress(host)) throw new ServiceError("Private or local addresses are not allowed.");
  if (/^(localhost|.*\.local|.*\.internal|metadata\.google\.internal)$/i.test(host)) throw new ServiceError("Internal hostnames are not allowed.");
  return u;
}

/** DNS lookup that refuses non-public addresses (checked at connect time, so DNS rebinding cannot bypass it). */
function safeLookup(hostname: string, options: object, cb: (err: NodeJS.ErrnoException | null, address: string | LookupAddress[], family?: number) => void) {
  dnsLookup(hostname, { all: true }, (err, addresses) => {
    if (err) return cb(err, "", 4);
    const list = addresses as LookupAddress[];
    const bad = list.find((a) => !isPublicAddress(a.address));
    if (bad || !list.length) return cb(Object.assign(new Error("Destination resolves to a non-public address"), { code: "EBLOCKED" }), "", 4);
    const all = (options as { all?: boolean }).all;
    return all ? cb(null, list) : cb(null, list[0].address, list[0].family);
  });
}

export function signPayload(secret: string, timestamp: string, body: string) {
  return `v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
}

function post(url: URL, body: string, headers: Record<string, string>): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request(
      url,
      { method: "POST", headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), "User-Agent": "Relaseal-Webhooks/1", ...headers }, lookup: safeLookup as never, timeout: 10_000 },
      (res) => {
        // Only the status matters: drop the body and the socket immediately (no redirects).
        resolve(res.statusCode ?? 0);
        res.destroy();
      },
    );
    const deadline = setTimeout(() => req.destroy(new Error("deadline exceeded")), 15_000);
    req.on("close", () => clearTimeout(deadline));
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end(body);
  });
}

/** Job handler: deliver one webhook. Retryable errors are thrown as ProviderError. */
export async function deliverWebhook(orgId: string, deliveryId: string) {
  const ctx = await withOrg(orgId, async (tx) => {
    const [d] = await tx.select().from(webhookDeliveriesOut).where(eq(webhookDeliveriesOut.id, deliveryId));
    if (!d || d.status === "delivered") return null;
    const [e] = await tx.select().from(webhookEndpoints).where(eq(webhookEndpoints.id, d.endpointId));
    const [ev] = await tx.select().from(outboundEvents).where(eq(outboundEvents.id, d.eventId));
    return { d, e, ev };
  });
  if (!ctx || !ctx.e.active) return { skipped: true };
  const { d, e, ev } = ctx;
  const body = JSON.stringify({ id: ev.id, type: ev.type, createdAt: ev.createdAt.toISOString(), organizationId: orgId, data: ev.payload });
  const timestamp = String(Math.floor(Date.now() / 1000));
  let status = 0,
    error: string | null = null;
  try {
    status = await post(new URL(e.url), body, {
      "Relaseal-Event": ev.type,
      "Relaseal-Delivery": d.id,
      "Relaseal-Timestamp": timestamp,
      "Relaseal-Signature": signPayload(open(e.secretEnc, appSecret()), timestamp, body),
    });
  } catch (err) {
    error = err instanceof Error ? err.message.slice(0, 300) : "error";
  }
  const ok = status >= 200 && status < 300;
  await withOrg(orgId, async (tx) => {
    await tx
      .update(webhookDeliveriesOut)
      .set({ status: ok ? "delivered" : status >= 400 && status < 500 && status !== 408 && status !== 429 ? "failed" : "pending", attempts: d.attempts + 1, responseStatus: status || null, error, deliveredAt: ok ? new Date() : null })
      .where(eq(webhookDeliveriesOut.id, d.id));
    const failures = ok ? 0 : e.consecutiveFailures + 1;
    await tx
      .update(webhookEndpoints)
      .set({ lastStatus: status || null, lastDeliveredAt: ok ? new Date() : e.lastDeliveredAt, consecutiveFailures: failures, active: failures < 50 })
      .where(eq(webhookEndpoints.id, e.id));
  });
  if (!ok) {
    const permanent = status >= 400 && status < 500 && status !== 408 && status !== 429;
    throw new ProviderError(`Webhook delivery failed (${status || error})`, status || undefined, !permanent);
  }
  return { delivered: true, status };
}

export async function createWebhookEndpoint(tx: Tx, actor: Actor, input: { url: string; events: string[] }) {
  const url = validateWebhookUrl(input.url);
  const events = EVENT_TYPES.filter((t) => input.events.includes(t));
  if (!events.length) throw new ServiceError("Subscribe to at least one event.");
  const secret = `whsec_${randomBytes(24).toString("base64url")}`;
  const [row] = await tx
    .insert(webhookEndpoints)
    .values({ organizationId: actor.orgId, url: url.toString(), secretEnc: seal(secret, appSecret()), events, createdBy: actor.userId! })
    .returning({ id: webhookEndpoints.id });
  await audit(tx, actor, "webhook.created", "webhook_endpoint", row.id, { host: url.host, events });
  return { id: row.id, secret };
}

export async function setWebhookActive(tx: Tx, actor: Actor, id: string, active: boolean) {
  const rows = await tx.update(webhookEndpoints).set({ active, consecutiveFailures: 0 }).where(eq(webhookEndpoints.id, id)).returning({ id: webhookEndpoints.id });
  if (!rows.length) throw new ServiceError("Endpoint not found.", "not_found");
  await audit(tx, actor, active ? "webhook.enabled" : "webhook.disabled", "webhook_endpoint", id);
}

export async function listWebhooks(tx: Tx) {
  const endpoints = await tx
    .select({ id: webhookEndpoints.id, url: webhookEndpoints.url, events: webhookEndpoints.events, active: webhookEndpoints.active, lastStatus: webhookEndpoints.lastStatus, lastDeliveredAt: webhookEndpoints.lastDeliveredAt, failures: webhookEndpoints.consecutiveFailures })
    .from(webhookEndpoints)
    .orderBy(desc(webhookEndpoints.createdAt));
  const recent = await tx
    .select({ id: webhookDeliveriesOut.id, endpointId: webhookDeliveriesOut.endpointId, status: webhookDeliveriesOut.status, attempts: webhookDeliveriesOut.attempts, responseStatus: webhookDeliveriesOut.responseStatus, type: outboundEvents.type, createdAt: webhookDeliveriesOut.createdAt })
    .from(webhookDeliveriesOut)
    .innerJoin(outboundEvents, eq(outboundEvents.id, webhookDeliveriesOut.eventId))
    .orderBy(desc(webhookDeliveriesOut.createdAt))
    .limit(30);
  return { endpoints, recent };
}
