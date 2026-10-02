import { and, desc, eq, ilike, inArray, isNull, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import { products, releases, repositories, providerConnections } from "../db/schema";
import { DEFAULT_REQUIREMENT_KEYS, REQUIREMENT_KEYS } from "../domain/completeness";
import { assertWithinPlan } from "./billing";
import { audit, ServiceError, slugify, type Actor } from "./core";

export const PRODUCT_TYPES = ["software", "desktop", "self_hosted", "sdk", "mobile", "firmware", "connected_device", "other"] as const;

export async function createProduct(
  tx: Tx,
  actor: Actor,
  input: { name: string; description?: string; productType?: string },
) {
  const name = input.name.trim();
  if (!name || name.length > 120) throw new ServiceError("Product name must be 1–120 characters.");
  await assertWithinPlan(actor.orgId, "products", tx);
  const productType = (PRODUCT_TYPES as readonly string[]).includes(input.productType ?? "") ? input.productType! : "software";
  const base = slugify(name, 60) || "product";
  let slug = base.length >= 2 ? base : `${base}-p`;
  for (let i = 2; (await tx.select({ id: products.id }).from(products).where(eq(products.slug, slug)).limit(1)).length; i++)
    slug = `${base}-${i}`;
  const [p] = await tx
    .insert(products)
    .values({
      organizationId: actor.orgId,
      slug,
      name,
      description: (input.description ?? "").trim().slice(0, 2000),
      productType,
      requiredEvidence: [...DEFAULT_REQUIREMENT_KEYS],
      createdBy: actor.userId,
    })
    .returning();
  await audit(tx, actor, "product.created", "product", p.id, { name, slug, productType });
  return p;
}

export async function countProducts(tx: Tx, q?: string) {
  const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(products).where(and(isNull(products.archivedAt), q ? ilike(products.name, `%${q.replace(/[%_\\]/g, (c) => `\\${c}`)}%`) : undefined));
  return n;
}

export async function listProducts(tx: Tx, opts: { q?: string; page?: number; pageSize?: number } = {}) {
  const pageSize = Math.min(Math.max(opts.pageSize ?? 500, 1), 500);
  const page = Math.max(opts.page ?? 1, 1);
  const rows = await tx
    .select()
    .from(products)
    .where(and(isNull(products.archivedAt), opts.q ? ilike(products.name, `%${opts.q.replace(/[%_\\]/g, (c) => `\\${c}`)}%`) : undefined))
    .orderBy(products.name)
    .limit(pageSize)
    .offset((page - 1) * pageSize);
  if (!rows.length) return [];
  const counts = await tx
    .select({ productId: releases.productId, n: sql<number>`count(*)::int`, latest: sql<Date | null>`max(${releases.publishedAt})` })
    .from(releases)
    .where(inArray(releases.productId, rows.map((r) => r.id)))
    .groupBy(releases.productId);
  return rows.map((p) => ({ ...p, releaseCount: counts.find((c) => c.productId === p.id)?.n ?? 0 }));
}

export async function getProductBySlug(tx: Tx, slug: string) {
  const [p] = await tx.select().from(products).where(and(eq(products.slug, slug), isNull(products.archivedAt))).limit(1);
  if (!p) throw new ServiceError("Product not found.", "not_found");
  return p;
}

export async function productRepositories(tx: Tx, productId: string) {
  return tx
    .select({
      id: repositories.id,
      fullName: repositories.fullName,
      htmlUrl: repositories.htmlUrl,
      provider: repositories.provider,
      isPrivate: repositories.isPrivate,
      lastSyncedAt: repositories.lastSyncedAt,
      syncError: repositories.syncError,
      status: repositories.status,
      mode: providerConnections.mode,
      connection: providerConnections.displayName,
      metadata: repositories.metadata,
      manageWebhooks: providerConnections.manageWebhooks,
    })
    .from(repositories)
    .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
    .where(and(eq(repositories.productId, productId), eq(repositories.status, "active")))
    .orderBy(desc(repositories.createdAt));
}

export async function updateRequiredEvidence(tx: Tx, actor: Actor, productId: string, keys: string[]) {
  const valid = REQUIREMENT_KEYS.filter((k) => keys.includes(k));
  if (!valid.length) throw new ServiceError("Select at least one evidence requirement.");
  await tx.update(products).set({ requiredEvidence: valid }).where(eq(products.id, productId));
  await audit(tx, actor, "product.evidence_policy_changed", "product", productId, { required: valid });
}
