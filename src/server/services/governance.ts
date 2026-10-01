// Human decisions: vulnerability decisions (VEX), release risk reviews, approvals and
// manually attached evidence. All are append-only; every one produces evidence + audit.
import { createHash, randomUUID } from "node:crypto";
import { and, desc, eq, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import {
  approvals,
  products,
  componentVersions,
  components,
  passportRecords,
  releases,
  riskReviews,
  vulnerabilityDecisions,
  vulnerabilityOccurrences,
} from "../db/schema";
import { can } from "../domain/roles";
import { normalizeDecision, DecisionError, safeHttpUrl, type DecisionInput } from "../domain/vex";
import { audit, captureEvidence, ServiceError, type Actor } from "./core";
import { loadPassport } from "./passport";
import { emitEvent } from "./events";

export async function recordDecision(tx: Tx, actor: Actor, occurrenceId: string, input: DecisionInput) {
  if (!actor.role || !actor.userId) throw new ServiceError("Decisions require a signed-in user.", "forbidden");
  let d;
  try {
    d = normalizeDecision(input, actor.role);
  } catch (e) {
    throw new ServiceError(e instanceof DecisionError ? e.message : "Invalid decision.", e instanceof DecisionError && /role|Only/.test(e.message) ? "forbidden" : "invalid");
  }
  // Serialise concurrent decisions on the same finding.
  await tx.select({ id: vulnerabilityOccurrences.id }).from(vulnerabilityOccurrences).where(eq(vulnerabilityOccurrences.id, occurrenceId)).for("update");
  const [occ] = await tx
    .select({
      id: vulnerabilityOccurrences.id,
      releaseId: vulnerabilityOccurrences.releaseId,
      vulnerabilityId: vulnerabilityOccurrences.vulnerabilityId,
      status: vulnerabilityOccurrences.status,
      componentIdentity: components.identity,
      componentVersion: componentVersions.version,
      purl: componentVersions.purl,
      productId: releases.productId,
    })
    .from(vulnerabilityOccurrences)
    .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
    .where(eq(vulnerabilityOccurrences.id, occurrenceId));
  if (!occ) throw new ServiceError("Finding not found.", "not_found");
  const [prev] = await tx
    .select({ id: vulnerabilityDecisions.id })
    .from(vulnerabilityDecisions)
    .where(eq(vulnerabilityDecisions.occurrenceId, occurrenceId))
    .orderBy(desc(vulnerabilityDecisions.createdAt))
    .limit(1);
  const [row] = await tx
    .insert(vulnerabilityDecisions)
    .values({ organizationId: actor.orgId, occurrenceId, previousDecisionId: prev?.id ?? null, actorUserId: actor.userId, ...d })
    .returning();
  await tx.update(vulnerabilityOccurrences).set({ status: d.status, statusUpdatedAt: new Date() }).where(eq(vulnerabilityOccurrences.id, occurrenceId));
  await captureEvidence(tx, actor, {
    productId: occ.productId,
    releaseId: occ.releaseId,
    type: "VULNERABILITY_DECISION",
    title: `${occ.vulnerabilityId} in ${occ.componentIdentity}@${occ.componentVersion}: ${d.vexStatus.replace(/_/g, " ")}`,
    source: "relaseal",
    sourceType: "vex_decision",
    externalId: occurrenceId,
    sourceTimestamp: row.createdAt,
    normalized: {
      vulnerability: occ.vulnerabilityId,
      component: occ.componentIdentity,
      version: occ.componentVersion,
      purl: occ.purl,
      status: d.status,
      vexStatus: d.vexStatus,
      justification: d.justification,
      impactStatement: d.impactStatement,
      actionStatement: d.actionStatement,
      ticketUrl: d.ticketUrl,
      decidedBy: actor.userId,
      decisionId: row.id,
    },
    links: [
      { entityType: "vulnerability_occurrence", entityId: occurrenceId },
      { entityType: "vulnerability_decision", entityId: row.id },
    ],
  });
  await emitEvent(tx, actor.orgId, "vulnerability.decision_recorded", { releaseId: occ.releaseId, productId: occ.productId, vulnerability: occ.vulnerabilityId, component: occ.componentIdentity, version: occ.componentVersion, status: d.status, vexStatus: d.vexStatus, justification: d.justification });
  await audit(tx, actor, "vex.updated", "vulnerability_occurrence", occurrenceId, {
    vulnerability: occ.vulnerabilityId,
    from: occ.status,
    to: d.status,
    vexStatus: d.vexStatus,
    justification: d.justification,
    decisionId: row.id,
  });
  return row;
}

export async function recordRiskReview(
  tx: Tx,
  actor: Actor,
  releaseId: string,
  input: { outcome: string; summary: string; residualRisks?: string },
) {
  if (!actor.role || !actor.userId || !can(actor.role, "risk.review")) throw new ServiceError("Your role cannot record risk reviews.", "forbidden");
  const outcomes = ["acceptable", "acceptable_with_conditions", "not_acceptable"] as const;
  const outcome = outcomes.find((o) => o === input.outcome);
  if (!outcome) throw new ServiceError("Choose a review outcome.");
  const summary = input.summary.trim();
  if (summary.length < 10 || summary.length > 8000) throw new ServiceError("Summarise the review in 10–8000 characters.");
  const residualRisks = (input.residualRisks ?? "").trim().slice(0, 8000);
  const [rel] = await tx.select({ productId: releases.productId }).from(releases).where(eq(releases.id, releaseId));
  if (!rel) throw new ServiceError("Release not found.", "not_found");
  const [row] = await tx.insert(riskReviews).values({ organizationId: actor.orgId, releaseId, outcome, summary, residualRisks, actorUserId: actor.userId }).returning();
  await captureEvidence(tx, actor, {
    productId: rel.productId,
    releaseId,
    type: "RISK_REVIEW",
    title: `Release risk review: ${outcome.replace(/_/g, " ")}`,
    source: "relaseal",
    sourceType: "risk_review",
    externalId: "release-risk-review",
    sourceTimestamp: row.createdAt,
    normalized: { outcome, summary, residualRisks, reviewer: actor.userId, reviewId: row.id },
    links: [{ entityType: "risk_review", entityId: row.id }],
  });
  await audit(tx, actor, "risk_decision.created", "risk_review", row.id, { releaseId, outcome });
  return row;
}

export async function approveRelease(
  tx: Tx,
  actor: Actor,
  releaseId: string,
  input: { decision: "approved" | "revoked"; comment?: string; expectedDigest: string },
) {
  if (!actor.role || !actor.userId || !can(actor.role, "release.approve")) throw new ServiceError("Your role cannot approve releases.", "forbidden");
  // Lock the release so evidence cannot change between digest computation and approval.
  await tx.select({ id: releases.id }).from(releases).where(eq(releases.id, releaseId)).for("update");
  const passport = await loadPassport(tx, releaseId);
  if (passport.digest !== input.expectedDigest)
    throw new ServiceError("The passport changed while you were reviewing it. Reload and review the latest evidence.", "conflict");
  if (input.decision === "approved") {
    const blocking = passport.completeness.items.filter((i) => i.key !== "approval" && i.state !== "complete");
    if (blocking.length)
      throw new ServiceError(`Resolve required evidence before approval: ${blocking.map((b) => b.label).join(", ")}.`, "conflict");
  }
  const comment = (input.comment ?? "").trim().slice(0, 4000);
  const [row] = await tx
    .insert(approvals)
    .values({ organizationId: actor.orgId, releaseId, decision: input.decision, passportDigest: passport.digest, comment, actorUserId: actor.userId, actorRole: actor.role })
    .returning();
  await captureEvidence(tx, actor, {
    productId: passport.product.id,
    releaseId,
    type: "APPROVAL",
    title: `Release ${input.decision} by ${actor.role.toLowerCase()}`,
    source: "relaseal",
    sourceType: "release_approval",
    externalId: "release-approval",
    sourceTimestamp: row.createdAt,
    normalized: { decision: input.decision, passportDigest: passport.digest, comment, approver: actor.userId, role: actor.role, approvalId: row.id },
    links: [{ entityType: "approval", entityId: row.id }],
  });
  if (input.decision === "approved")
    await tx.insert(passportRecords).values({
      organizationId: actor.orgId,
      releaseId,
      kind: "approval",
      digest: passport.digest,
      document: passport.basis as unknown as Record<string, unknown>,
      createdBy: actor.userId,
    });
  await audit(tx, actor, input.decision === "approved" ? "approval.given" : "approval.revoked", "release", releaseId, { digest: passport.digest, approvalId: row.id });
  if (input.decision === "approved")
    await emitEvent(tx, actor.orgId, "release.approved", { releaseId, productId: passport.product.id, version: passport.release.version, digest: passport.digest, completeness: passport.completeness.percent, role: actor.role });
  return row;
}

export const DOCUMENT_KINDS = {
  security_test: "Security test report",
  penetration_test: "Penetration test",
  advisory: "Security advisory",
  release_notes: "Release notes",
  user_information: "User information / instructions",
  design: "Design / architecture document",
  update_mechanism: "Update mechanism description",
  conformity: "Conformity assessment / EU DoC",
  other: "Other",
} as const;

export async function attachDocument(
  tx: Tx,
  actor: Actor,
  releaseId: string | null,
  input: { title: string; kind: string; url?: string | null; content?: string | null; fileName?: string | null; fileSha256?: string | null; productId?: string },
) {
  if (!actor.role || !can(actor.role, "product.write")) throw new ServiceError("Your role cannot attach evidence.", "forbidden");
  const title = input.title.trim();
  if (title.length < 3 || title.length > 200) throw new ServiceError("Title must be 3–200 characters.");
  const kind = (Object.keys(DOCUMENT_KINDS) as (keyof typeof DOCUMENT_KINDS)[]).find((k) => k === input.kind);
  if (!kind) throw new ServiceError("Choose a document type.");
  const url = input.url ? safeHttpUrl(input.url) : null;
  if (input.url && !url) throw new ServiceError("Link must be an http(s) URL.");
  const content = (input.content ?? "").trim().slice(0, 20000);
  if (!url && !content && !input.fileSha256) throw new ServiceError("Provide a link, a file or a description.");
  let productId = input.productId ?? null;
  if (releaseId) {
    const [rel] = await tx.select({ productId: releases.productId }).from(releases).where(eq(releases.id, releaseId));
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    productId = rel.productId;
  } else if (productId) {
    const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, productId));
    if (!p) throw new ServiceError("Product not found.", "not_found");
  } else throw new ServiceError("A release or product is required.");
  const id = randomUUID();
  const result = await captureEvidence(tx, actor, {
    productId: productId!,
    releaseId,
    type: "DOCUMENT",
    title,
    source: "upload",
    sourceType: kind,
    externalId: id,
    sourceUrl: url,
    sourceTimestamp: new Date(),
    normalized: {
      kind,
      title,
      url,
      fileName: input.fileName ?? null,
      fileSha256: input.fileSha256 ?? null,
      contentSha256: content ? createHash("sha256").update(content).digest("hex") : null,
      content: content || null,
    },
  });
  return result;
}

export async function recordExport(tx: Tx, actor: Actor, releaseId: string, digest: string, document: Record<string, unknown>) {
  if (!actor.userId) return;
  // One record per user, digest and format per hour is enough for the audit trail.
  const recent = await tx
    .select({ id: passportRecords.id })
    .from(passportRecords)
    .where(
      and(
        eq(passportRecords.releaseId, releaseId),
        eq(passportRecords.kind, "export"),
        eq(passportRecords.digest, digest),
        eq(passportRecords.createdBy, actor.userId),
        sql`${passportRecords.document}->>'format' = ${String(document.format ?? "")}`,
        sql`${passportRecords.createdAt} > now() - interval '1 hour'`,
      ),
    )
    .limit(1);
  if (recent.length) return;
  await tx.insert(passportRecords).values({ organizationId: actor.orgId, releaseId, kind: "export", digest, document, createdBy: actor.userId });
  await audit(tx, actor, "passport.exported", "release", releaseId, { digest });
}
