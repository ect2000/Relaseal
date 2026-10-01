// Product inventory, support lifecycle and scope assessments (Phase 2).
import { and, desc, eq } from "drizzle-orm";
import type { Tx } from "../db/client";
import { productVariants, products, releases, scopeAssessments, supportPolicies } from "../db/schema";
import type { ReleaseRule } from "../db/schema-phase2";
import { evaluateScope, SCOPE_QUESTIONS, SCOPE_RULES_VERSION, IMPORTANT_CATEGORIES } from "../compliance/scope";
import { CRA } from "../compliance/cra";
import { contentDigest } from "../domain/canonical";
import { safeHttpUrl } from "../domain/vex";
import { assertProduct, audit, ServiceError, type Actor } from "./core";

const MARKETS = ["EU", "EEA", "UK", "CH", "US", "Other"];
const DISTRIBUTION = ["download", "app_store", "package_registry", "preinstalled", "saas_component", "physical_device"];

export async function updateProductProfile(
  tx: Tx,
  actor: Actor,
  productId: string,
  input: {
    name?: string;
    description?: string;
    intendedPurpose?: string;
    manufacturerName?: string;
    manufacturerAddress?: string;
    securityContact?: string;
    cvdPolicyUrl?: string;
    markets?: string[];
    distribution?: string[];
    remoteDataProcessing?: string;
  },
) {
  await assertProduct(tx, productId);
  const cvd = input.cvdPolicyUrl?.trim() ? safeHttpUrl(input.cvdPolicyUrl.trim()) : null;
  if (input.cvdPolicyUrl?.trim() && !cvd) throw new ServiceError("CVD policy must be an http(s) URL.");
  const contact = (input.securityContact ?? "").trim();
  if (contact && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contact) && !safeHttpUrl(contact))
    throw new ServiceError("Security contact must be an email address or an http(s) URL.");
  const name = input.name?.trim();
  if (name !== undefined && (!name || name.length > 120)) throw new ServiceError("Product name must be 1–120 characters.");
  const values = {
    ...(name ? { name } : {}),
    description: (input.description ?? "").trim().slice(0, 2000),
    intendedPurpose: (input.intendedPurpose ?? "").trim().slice(0, 4000),
    manufacturerName: input.manufacturerName?.trim().slice(0, 200) || null,
    manufacturerAddress: input.manufacturerAddress?.trim().slice(0, 500) || null,
    securityContact: contact.slice(0, 320) || null,
    cvdPolicyUrl: cvd,
    markets: (input.markets ?? []).filter((m) => MARKETS.includes(m)),
    distribution: (input.distribution ?? []).filter((d) => DISTRIBUTION.includes(d)),
    remoteDataProcessing: input.remoteDataProcessing === "yes" ? true : input.remoteDataProcessing === "no" ? false : null,
  };
  await tx.update(products).set(values).where(eq(products.id, productId));
  await audit(tx, actor, "product.profile_updated", "product", productId, { fields: Object.keys(values) });
}

export async function addVariant(tx: Tx, actor: Actor, productId: string, input: { name: string; description?: string; hardware?: boolean }) {
  await assertProduct(tx, productId);
  const name = input.name.trim();
  if (!name || name.length > 120) throw new ServiceError("Variant name must be 1–120 characters.");
  const [v] = await tx
    .insert(productVariants)
    .values({ organizationId: actor.orgId, productId, name, description: (input.description ?? "").trim().slice(0, 2000), hardware: !!input.hardware })
    .onConflictDoNothing()
    .returning();
  if (!v) throw new ServiceError("A variant with that name exists.", "conflict");
  await audit(tx, actor, "product.variant_added", "product", productId, { variant: name });
  return v;
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

export async function setSupportPolicy(
  tx: Tx,
  actor: Actor,
  productId: string,
  input: { supportStart: string; supportEnd: string; updatePolicy: string; rationale?: string; endDatePublished?: boolean; releaseRule?: string },
) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  await assertProduct(tx, productId);
  if (!DATE.test(input.supportStart) || !DATE.test(input.supportEnd)) throw new ServiceError("Dates must be YYYY-MM-DD.");
  if (input.supportEnd < input.supportStart) throw new ServiceError("Support end must be after support start.");
  const updatePolicy = input.updatePolicy.trim();
  if (updatePolicy.length < 10) throw new ServiceError("Describe the security update policy (at least 10 characters).");
  const rules: ReleaseRule[] = ["all", "latest_minor_per_major", "latest_only", "explicit"];
  const releaseRule = rules.find((r) => r === input.releaseRule) ?? "all";
  const [row] = await tx
    .insert(supportPolicies)
    .values({
      organizationId: actor.orgId,
      productId,
      supportStart: input.supportStart,
      supportEnd: input.supportEnd,
      updatePolicy: updatePolicy.slice(0, 8000),
      rationale: (input.rationale ?? "").trim().slice(0, 8000),
      endDatePublished: !!input.endDatePublished,
      releaseRule,
      actorUserId: actor.userId,
    })
    .returning();
  await audit(tx, actor, "support_policy.recorded", "product", productId, { supportStart: row.supportStart, supportEnd: row.supportEnd, releaseRule });
  return row;
}

export async function supportHistory(tx: Tx, productId: string) {
  return tx.select().from(supportPolicies).where(eq(supportPolicies.productId, productId)).orderBy(desc(supportPolicies.createdAt));
}

export async function setReleaseSupport(tx: Tx, actor: Actor, releaseId: string, input: { supportEnd: string | null; note?: string }) {
  if (input.supportEnd && !DATE.test(input.supportEnd)) throw new ServiceError("Date must be YYYY-MM-DD.");
  const rows = await tx
    .update(releases)
    .set({ supportEnd: input.supportEnd, supportNote: (input.note ?? "").trim().slice(0, 1000) || null })
    .where(eq(releases.id, releaseId))
    .returning({ id: releases.id });
  if (!rows.length) throw new ServiceError("Release not found.", "not_found");
  await audit(tx, actor, "release.support_updated", "release", releaseId, { supportEnd: input.supportEnd });
}

export function scopeQuestionnaire() {
  return { questions: SCOPE_QUESTIONS, categories: IMPORTANT_CATEGORIES, rulesVersion: SCOPE_RULES_VERSION };
}

export async function recordScopeAssessment(tx: Tx, actor: Actor, productId: string, answers: Record<string, string>, categories: string[]) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  await assertProduct(tx, productId);
  const clean: Record<string, "yes" | "no" | "unsure"> = {};
  for (const q of SCOPE_QUESTIONS) {
    const v = answers[q.id];
    clean[q.id] = v === "yes" || v === "no" ? v : "unsure";
  }
  const cats = categories.filter((c) => IMPORTANT_CATEGORIES.some((x) => x.id === c));
  const result = evaluateScope({ answers: clean, categories: cats });
  const [row] = await tx
    .insert(scopeAssessments)
    .values({
      organizationId: actor.orgId,
      productId,
      frameworkId: CRA.id,
      rulesVersion: SCOPE_RULES_VERSION,
      answers: { answers: clean, categories: cats },
      outcome: result.outcome,
      findings: result.findings,
      actorUserId: actor.userId,
    })
    .returning();
  await audit(tx, actor, "scope.assessed", "product", productId, { outcome: result.outcome, rulesVersion: SCOPE_RULES_VERSION, assessmentId: row.id });
  return row;
}

export function scopeDigest(a: { answers: unknown; outcome: string; findings: unknown; rulesVersion: string }) {
  return contentDigest({ answers: a.answers, outcome: a.outcome, findings: a.findings, rulesVersion: a.rulesVersion });
}

export async function latestScope(tx: Tx, productId: string) {
  const [row] = await tx.select().from(scopeAssessments).where(and(eq(scopeAssessments.productId, productId))).orderBy(desc(scopeAssessments.createdAt)).limit(1);
  return row ?? null;
}

export const PRODUCT_MARKETS = MARKETS;
export const PRODUCT_DISTRIBUTION = DISTRIBUTION;
