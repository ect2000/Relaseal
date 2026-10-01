// EU declarations of conformity per product: prefilled from the product profile, scope
// assessment and releases; each saved revision is immutable, digested and approvable.
import "server-only";
import { and, desc, eq, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import { conformityDeclarations, organizations, products, releases, scopeAssessments } from "../db/schema";
import { contentDigest } from "../domain/canonical";
import { DECLARATION_FIELDS, suggestedProcedure } from "../compliance/declaration";
import { IMPORTANT_CATEGORIES } from "../compliance/scope";
import { audit, ServiceError, type Actor } from "./core";
import { approvalsFor } from "./approvals";

export async function declarationView(tx: Tx, productId: string) {
  const [p] = await tx.select().from(products).where(eq(products.id, productId)).limit(1);
  if (!p) throw new ServiceError("Product not found.", "not_found");
  const revisions = await tx.select().from(conformityDeclarations).where(eq(conformityDeclarations.productId, productId)).orderBy(desc(conformityDeclarations.revision));
  const current = revisions[0] ?? null;
  const approvals = current ? await approvalsFor(tx, "conformity_declaration", current.id) : [];
  const [scope] = await tx.select().from(scopeAssessments).where(eq(scopeAssessments.productId, productId)).orderBy(desc(scopeAssessments.createdAt)).limit(1);
  const cats = IMPORTANT_CATEGORIES.filter((c) => scope?.answers.categories?.includes(c.id));
  const cls = cats.some((c) => c.cls === "critical") ? "critical" : cats.some((c) => c.cls === "II") ? "II" : cats.length ? "I" : "default";
  const [org] = await systemDb().select({ name: organizations.name }).from(organizations).where(eq(organizations.id, p.organizationId));
  const versions = await tx.select({ version: releases.version }).from(releases).where(and(eq(releases.productId, productId), sql`${releases.publishedAt} is not null`)).orderBy(desc(releases.publishedAt)).limit(5);
  const prefill: Record<string, string> = {
    product_name: p.name,
    product_type: p.intendedPurpose ? p.intendedPurpose.split(/[.\n]/)[0].slice(0, 200) : p.productType,
    product_identification: versions.length ? `Software releases ${versions.map((v) => v.version).reverse().join(", ")} and later releases covered by the support period.` : "",
    manufacturer_name: p.manufacturerName ?? org?.name ?? "",
    manufacturer_address: p.manufacturerAddress ?? "",
    procedure: suggestedProcedure(cls),
    date: new Date().toISOString().slice(0, 10),
  };
  return { product: p, current, revisions, approvals, approved: approvals[0]?.decision === "approved", classification: cls, scopeAt: scope?.createdAt ?? null, prefill };
}

export async function saveDeclaration(tx: Tx, actor: Actor, productId: string, input: Record<string, string>) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, productId)).for("update");
  if (!p) throw new ServiceError("Product not found.", "not_found");
  const content = Object.fromEntries(DECLARATION_FIELDS.map((f) => [f.key, String(input[f.key] ?? "").trim().slice(0, 2000)]));
  const [{ n }] = await tx.select({ n: sql<number>`coalesce(max(${conformityDeclarations.revision}), 0)::int` }).from(conformityDeclarations).where(eq(conformityDeclarations.productId, productId));
  const revision = n + 1;
  const digest = contentDigest({ product: productId, revision, content });
  const [row] = await tx.insert(conformityDeclarations).values({ organizationId: actor.orgId, productId, revision, content, digest, actorUserId: actor.userId }).returning();
  await audit(tx, actor, "declaration.saved", "conformity_declaration", row.id, { productId, revision, digest });
  return row;
}
