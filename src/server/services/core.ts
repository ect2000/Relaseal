// Shared service primitives: actor, audit log, evidence ledger.
// Services receive an explicit Actor and a tenant transaction (see withOrg); they never
// read cookies or headers, which keeps them usable from jobs, webhooks and tests.
import { and, eq } from "drizzle-orm";
import type { Tx } from "../db/client";
import { auditEvents, evidence, evidenceLinks, products, type EvidenceType, type Role } from "../db/schema";
import { contentDigest } from "../domain/canonical";

export interface Actor {
  orgId: string;
  userId: string | null;
  role: Role | null;
  kind: "user" | "system" | "provider" | "api";
  /** API token prefix when kind = "api" (recorded as the audit actor). */
  apiToken?: string;
}

export const systemActor = (orgId: string): Actor => ({ orgId, userId: null, role: null, kind: "system" });

export class ServiceError extends Error {
  constructor(
    message: string,
    readonly code: "invalid" | "not_found" | "forbidden" | "conflict" | "unavailable" = "invalid",
  ) {
    super(message);
  }
}

export async function audit(
  tx: Tx,
  actor: Actor,
  action: string,
  entityType: string,
  entityId: string | null,
  metadata: Record<string, unknown> = {},
) {
  await tx.insert(auditEvents).values({
    organizationId: actor.orgId,
    actorType: actor.kind,
    actorId: actor.userId ?? (actor.apiToken ? `token:${actor.apiToken}` : null),
    action,
    entityType,
    entityId,
    metadata,
    // created_at / prev_hash / hash are set by the chaining trigger.
    createdAt: new Date(),
    hash: "",
    seq: 0,
  } as typeof auditEvents.$inferInsert);
}

export interface EvidenceInput {
  productId: string;
  releaseId: string | null;
  type: EvidenceType;
  title: string;
  source: string;
  sourceType: string;
  externalId: string;
  sourceUrl?: string | null;
  sourceTimestamp?: Date | null;
  normalized: Record<string, unknown>;
  links?: { entityType: string; entityId: string }[];
}

/**
 * Records evidence. Identical content for the same (release, type, source, externalId)
 * is a no-op; changed content supersedes the previous record, which is retained.
 */
export async function captureEvidence(
  tx: Tx,
  actor: Actor,
  input: EvidenceInput,
): Promise<{ id: string; changed: boolean }> {
  const contentHash = contentDigest(input.normalized);
  const conds = [
    eq(evidence.type, input.type),
    eq(evidence.source, input.source),
    eq(evidence.externalId, input.externalId),
    eq(evidence.status, "active"),
    eq(evidence.productId, input.productId),
  ];
  if (input.releaseId) conds.push(eq(evidence.releaseId, input.releaseId));
  const [existing] = await tx.select({ id: evidence.id, contentHash: evidence.contentHash }).from(evidence).where(and(...conds)).limit(1);
  if (existing && existing.contentHash === contentHash) return { id: existing.id, changed: false };
  if (existing) await tx.update(evidence).set({ status: "superseded" }).where(eq(evidence.id, existing.id));
  const [row] = await tx
    .insert(evidence)
    .values({
      organizationId: actor.orgId,
      productId: input.productId,
      releaseId: input.releaseId,
      type: input.type,
      title: input.title.slice(0, 300),
      source: input.source,
      sourceType: input.sourceType,
      externalId: input.externalId,
      sourceUrl: input.sourceUrl ?? null,
      sourceTimestamp: input.sourceTimestamp ?? null,
      capturedBy: actor.userId,
      contentHash,
      normalized: input.normalized,
    })
    .returning({ id: evidence.id });
  if (existing) await tx.update(evidence).set({ supersededBy: row.id }).where(eq(evidence.id, existing.id));
  const links = [...(input.links ?? [])];
  if (input.releaseId) links.push({ entityType: "release", entityId: input.releaseId });
  links.push({ entityType: "product", entityId: input.productId });
  await tx
    .insert(evidenceLinks)
    .values(links.map((l) => ({ evidenceId: row.id, organizationId: actor.orgId, ...l })))
    .onConflictDoNothing();
  await audit(tx, actor, existing ? "evidence.superseded" : "evidence.captured", "evidence", row.id, {
    type: input.type,
    externalId: input.externalId,
    contentHash,
    ...(existing ? { previous: existing.id } : {}),
    releaseId: input.releaseId,
  });
  return { id: row.id, changed: true };
}

/** Confirms a product belongs to the caller's organization (RLS-filtered read). */
export async function assertProduct(tx: Tx, productId: string) {
  const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, productId)).limit(1);
  if (!p) throw new ServiceError("Product not found.", "not_found");
}

export function slugify(input: string, max = 48) {
  return input
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max)
    .replace(/-+$/g, "");
}
