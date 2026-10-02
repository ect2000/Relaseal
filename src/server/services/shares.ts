// Customer share links (trust center): a read-only, revocable, expiring view of a
// release's passport with its SBOM, VEX, advisories and approved EU declaration. Tokens
// are stored hashed; the URL is shown once.
import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { and, desc, eq, isNull, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import { products, releases, shareLinks } from "../db/schema";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, type Actor } from "./core";

const hash = (t: string) => createHash("sha256").update(t).digest("hex");
const TOKEN = /^shr_[A-Za-z0-9_-]{32}$/;

export async function createShare(
  tx: Tx,
  actor: Actor,
  input: { productId: string; releaseId?: string | null; label: string; days?: number | null; includeSbom?: boolean; includeVex?: boolean; includeDeclaration?: boolean },
) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const label = input.label.trim().slice(0, 120);
  if (!label) throw new ServiceError("Name the recipient (e.g. the customer).");
  const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, input.productId)).limit(1);
  if (!p) throw new ServiceError("Product not found.", "not_found");
  if (input.releaseId) {
    const [r] = await tx.select({ id: releases.id }).from(releases).where(and(eq(releases.id, input.releaseId), eq(releases.productId, input.productId))).limit(1);
    if (!r) throw new ServiceError("Release not found.", "not_found");
  }
  const days = input.days && input.days > 0 ? Math.min(Math.round(input.days), 730) : null;
  const token = `shr_${randomBytes(24).toString("base64url")}`;
  const [row] = await tx
    .insert(shareLinks)
    .values({
      organizationId: actor.orgId,
      productId: input.productId,
      releaseId: input.releaseId ?? null,
      tokenHash: hash(token),
      label,
      includeSbom: input.includeSbom ?? true,
      includeVex: input.includeVex ?? true,
      includeDeclaration: input.includeDeclaration ?? true,
      expiresAt: days ? new Date(Date.now() + days * 86_400_000) : null,
      createdBy: actor.userId,
    })
    .returning({ id: shareLinks.id });
  await audit(tx, actor, "share.created", "share_link", row.id, { label, productId: input.productId, releaseId: input.releaseId ?? "latest", days });
  return { id: row.id, url: `${siteUrl()}/share/${token}` };
}

export async function revokeShare(tx: Tx, actor: Actor, id: string) {
  const rows = await tx.update(shareLinks).set({ revokedAt: new Date() }).where(and(eq(shareLinks.id, id), isNull(shareLinks.revokedAt))).returning({ label: shareLinks.label });
  if (!rows.length) throw new ServiceError("Link not found.", "not_found");
  await audit(tx, actor, "share.revoked", "share_link", id, { label: rows[0].label });
}

export async function listShares(tx: Tx, productId: string) {
  return tx.select().from(shareLinks).where(eq(shareLinks.productId, productId)).orderBy(desc(shareLinks.createdAt));
}

/** Public lookup (no session). Counts the view. Returns null for unknown, revoked or expired links. */
export async function resolveShare(token: string, countView = true) {
  if (!TOKEN.test(token)) return null;
  const db = systemDb();
  const [link] = await db.select().from(shareLinks).where(eq(shareLinks.tokenHash, hash(token))).limit(1);
  if (!link || link.revokedAt || (link.expiresAt && link.expiresAt < new Date())) return null;
  let releaseId = link.releaseId;
  if (!releaseId) {
    const [latest] = await db
      .select({ id: releases.id })
      .from(releases)
      .where(eq(releases.productId, link.productId))
      .orderBy(sql`${releases.publishedAt} desc nulls last`, desc(releases.discoveredAt))
      .limit(1);
    releaseId = latest?.id ?? null;
  }
  if (countView) await db.update(shareLinks).set({ views: sql`${shareLinks.views} + 1`, lastViewedAt: new Date() }).where(eq(shareLinks.id, link.id));
  return { link, releaseId };
}
