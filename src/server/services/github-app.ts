import "server-only";
import { createHmac, timingSafeEqual } from "node:crypto";
import { and, eq, inArray, sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { providerConnections, releases, repositories, webhookDeliveries } from "../db/schema";
import { appSecret, env } from "../env";
import { installationState } from "../providers/github/app";
import { enqueue } from "../jobs/queue";
import { audit, systemActor, type Actor } from "./core";
import { log } from "../log";
import { emitEvent } from "./events";

/** Install-flow state: binds the GitHub redirect to one org + user for 15 minutes. */
export function signState(payload: { org: string; user: string }): string {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 15 * 60_000 })).toString("base64url");
  const mac = createHmac("sha256", appSecret()).update(`gh-install.${body}`).digest("base64url");
  return `${body}.${mac}`;
}

export function verifyState(state: string | null): { org: string; user: string } | null {
  if (!state || state.length > 1000) return null;
  const [body, mac] = state.split(".");
  if (!body || !mac) return null;
  const expected = createHmac("sha256", appSecret()).update(`gh-install.${body}`).digest("base64url");
  const a = Buffer.from(mac),
    b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const v = JSON.parse(Buffer.from(body, "base64url").toString()) as { org: string; user: string; exp: number };
    return v.exp > Date.now() ? { org: v.org, user: v.user } : null;
  } catch {
    return null;
  }
}

export async function saveInstallation(actor: Actor, installationId: number, account: string | null) {
  const db = systemDb();
  const [existing] = await db
    .select({ org: providerConnections.organizationId })
    .from(providerConnections)
    .where(and(eq(providerConnections.provider, "github"), eq(providerConnections.installationId, installationId)));
  if (existing && existing.org !== actor.orgId) throw new Error("This GitHub installation is already linked to another organization.");
  await withOrg(actor.orgId, async (tx) => {
    if (existing) {
      await tx.update(providerConnections).set({ status: "active", externalAccount: account }).where(eq(providerConnections.installationId, installationId));
    } else {
      const [c] = await tx
        .insert(providerConnections)
        .values({ organizationId: actor.orgId, provider: "github", mode: "github_app", displayName: `GitHub App (${account ?? installationId})`, externalAccount: account, installationId, createdBy: actor.userId })
        .returning();
      await audit(tx, actor, "integration.connected", "provider_connection", c.id, { provider: "github", mode: "github_app", installationId, account });
    }
  });
}

type J = Record<string, unknown>;

/** Records the delivery id; returns false when it was already processed (replay). */
async function firstDelivery(id: string, event: string) {
  const rows = await systemDb()
    .insert(webhookDeliveries)
    .values({ deliveryId: id.slice(0, 100), provider: "github", event: event.slice(0, 60), status: "accepted" })
    .onConflictDoNothing()
    .returning();
  return rows.length > 0;
}

export async function handleGithubWebhook(event: string, deliveryId: string, payload: J): Promise<string> {
  if (!(await firstDelivery(deliveryId, event))) return "duplicate";
  const repo = (payload.repository ?? {}) as J;
  const repoId = repo.id != null ? String(repo.id) : null;
  const db = systemDb();

  if (event === "installation" && ["deleted", "suspend", "unsuspend"].includes(String(payload.action))) {
    // Never trust the payload alone for state changes (a captured body could be replayed
    // under a new delivery id): re-read the installation's current state from GitHub.
    const id = Number((payload.installation as J)?.id);
    if (!Number.isSafeInteger(id)) return "ignored";
    const e = env();
    const status = await installationState({ appId: e.GITHUB_APP_ID!, privateKey: e.GITHUB_APP_PRIVATE_KEY! }, id);
    await db.update(providerConnections).set({ status }).where(and(eq(providerConnections.provider, "github"), eq(providerConnections.installationId, id)));
    return `installation ${status}`;
  }
  if (!repoId) return "ignored";
  // Cross-tenant routing: which organizations track this repository?
  const targets = await db
    .select({ id: repositories.id, org: repositories.organizationId, productId: repositories.productId })
    .from(repositories)
    .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
    .where(and(eq(repositories.provider, "github"), eq(repositories.externalId, repoId), eq(repositories.status, "active"), eq(providerConnections.status, "active")));
  if (!targets.length) return "untracked repository";

  if (event === "release" && ["published", "released", "prereleased", "created", "edited"].includes(String(payload.action))) {
    const rel = (payload.release ?? {}) as J;
    if (rel.draft === true || typeof rel.tag_name !== "string") return "ignored draft";
    for (const t of targets) {
      const actor: Actor = { ...systemActor(t.org), kind: "provider" };
      await withOrg(t.org, async (tx) => {
        const inserted = await tx
          .insert(releases)
          .values({
            organizationId: t.org,
            productId: t.productId,
            repositoryId: t.id,
            version: String(rel.tag_name).slice(0, 128),
            tagName: String(rel.tag_name),
            name: typeof rel.name === "string" ? rel.name : null,
            providerReleaseId: String(rel.id),
            publishedAt: typeof rel.published_at === "string" ? new Date(rel.published_at) : null,
            isPrerelease: rel.prerelease === true,
            source: "provider",
            htmlUrl: typeof rel.html_url === "string" ? rel.html_url : null,
          })
          .onConflictDoNothing()
          .returning({ id: releases.id });
        const [row] = inserted.length
          ? inserted
          : await tx.select({ id: releases.id }).from(releases).where(and(eq(releases.productId, t.productId), eq(releases.version, String(rel.tag_name))));
        if (inserted.length) {
          await audit(tx, actor, "release.discovered", "release", row.id, { version: rel.tag_name, via: "webhook" });
          await emitEvent(tx, t.org, "release.created", { releaseId: row.id, productId: t.productId, version: String(rel.tag_name), source: "webhook" });
        }
        await enqueue(tx, t.org, "release.collect", { releaseId: row.id }, { dedupeKey: `collect:${row.id}`, delaySeconds: 30 });
      });
    }
    return `release queued for ${targets.length} product(s)`;
  }

  if (event === "workflow_run" && payload.action === "completed") {
    const sha = String((payload.workflow_run as J)?.head_sha ?? "");
    if (!/^[0-9a-f]{40}$/.test(sha)) return "ignored";
    let n = 0;
    for (const t of targets) {
      await withOrg(t.org, async (tx) => {
        const rows = await tx.select({ id: releases.id }).from(releases).where(and(eq(releases.repositoryId, t.id), eq(releases.commitSha, sha)));
        for (const r of rows) {
          n++;
          await enqueue(tx, t.org, "release.collect", { releaseId: r.id }, { dedupeKey: `collect:${r.id}`, delaySeconds: 15 });
        }
      });
    }
    return `re-collect queued for ${n} release(s)`;
  }
  return "ignored";
}

/**
 * Continuous monitoring: re-query vulnerabilities for releases whose last scan is
 * older than `hours`. New advisories then appear as new findings on old releases.
 */
export async function scheduleRescans(hours = 24, limit = 50) {
  const rows = (await systemDb().execute(sql`
    select r.id, r.organization_id from relaseal.releases r
    where exists (select 1 from relaseal.sboms s where s.release_id = r.id and s.status = 'parsed')
      and not exists (select 1 from relaseal.vulnerability_scans v where v.release_id = r.id and v.started_at > now() - make_interval(hours => ${hours}))
    order by r.discovered_at desc limit ${limit}`)) as unknown as { id: string; organization_id: string }[];
  for (const r of rows) await withOrg(r.organization_id, (tx) => enqueue(tx, r.organization_id, "release.scan", { releaseId: r.id }, { dedupeKey: `scan:${r.id}` }));
  if (rows.length) log.info("rescans.scheduled", { count: rows.length });
  return rows.length;
}

export async function markDelivery(id: string, status: "ignored", detail: string) {
  await systemDb().update(webhookDeliveries).set({ status, detail: detail.slice(0, 500) }).where(inArray(webhookDeliveries.deliveryId, [id]));
}

/** Forgets a delivery that failed to process so GitHub's redelivery is accepted. */
export async function forgetDelivery(id: string) {
  await systemDb().delete(webhookDeliveries).where(eq(webhookDeliveries.deliveryId, id));
}
