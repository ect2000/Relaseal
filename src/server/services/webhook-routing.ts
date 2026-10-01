// Shared webhook effects: a release appeared (create + collect) or CI finished for a
// commit (re-collect the releases at that commit). Used by every provider's webhooks.
import "server-only";
import { createHash } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { releases, webhookDeliveries } from "../db/schema";
import { enqueue } from "../jobs/queue";
import { audit, systemActor, type Actor } from "./core";
import { emitEvent } from "./events";
import { webUrl } from "../providers/base";

export interface RepoTarget {
  id: string;
  org: string;
  productId: string;
}

export interface ReleaseHint {
  tag: string;
  name?: string | null;
  providerReleaseId?: string | null;
  publishedAt?: Date | null;
  isPrerelease?: boolean;
  htmlUrl?: string | null;
}

/** Records the delivery id; returns false when it was already processed (replay). */
export async function firstDelivery(provider: string, id: string, event: string) {
  const key = id.length <= 100 ? id : createHash("sha256").update(id).digest("hex");
  const rows = await systemDb()
    .insert(webhookDeliveries)
    .values({ deliveryId: key, provider: provider.slice(0, 40), event: event.slice(0, 60), status: "accepted" })
    .onConflictDoNothing()
    .returning();
  return rows.length > 0;
}

export function deliveryKey(scope: string, id: string) {
  const k = `${scope}:${id}`;
  return k.length <= 100 ? k : createHash("sha256").update(k).digest("hex");
}

export async function queueRelease(t: RepoTarget, hint: ReleaseHint, via: string) {
  const tag = hint.tag.trim();
  if (!tag || tag.length > 128) return;
  const actor: Actor = { ...systemActor(t.org), kind: "provider" };
  await withOrg(t.org, async (tx) => {
    const inserted = await tx
      .insert(releases)
      .values({
        organizationId: t.org,
        productId: t.productId,
        repositoryId: t.id,
        version: tag,
        tagName: tag,
        name: hint.name ?? null,
        providerReleaseId: hint.providerReleaseId ?? null,
        publishedAt: hint.publishedAt ?? null,
        isPrerelease: hint.isPrerelease ?? false,
        source: "provider",
        htmlUrl: webUrl(hint.htmlUrl),
      })
      .onConflictDoNothing()
      .returning({ id: releases.id });
    const [row] = inserted.length
      ? inserted
      : await tx.select({ id: releases.id }).from(releases).where(and(eq(releases.productId, t.productId), eq(releases.version, tag)));
    if (!row) return;
    if (inserted.length) {
      await audit(tx, actor, "release.discovered", "release", row.id, { version: tag, via });
      await emitEvent(tx, t.org, "release.created", { releaseId: row.id, productId: t.productId, version: tag, source: "webhook" });
    }
    await enqueue(tx, t.org, "release.collect", { releaseId: row.id }, { dedupeKey: `collect:${row.id}`, delaySeconds: 30 });
  });
}

/** CI finished for a commit: re-collect releases at that commit. Returns how many. */
export async function queueRecollect(t: RepoTarget, sha: string) {
  if (!/^[0-9a-f]{40}$/.test(sha)) return 0;
  return withOrg(t.org, async (tx) => {
    const rows = await tx.select({ id: releases.id }).from(releases).where(and(eq(releases.repositoryId, t.id), eq(releases.commitSha, sha)));
    for (const r of rows) await enqueue(tx, t.org, "release.collect", { releaseId: r.id }, { dedupeKey: `collect:${r.id}`, delaySeconds: 15 });
    return rows.length;
  });
}
