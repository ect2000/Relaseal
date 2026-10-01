// Human approval of an exact version (digest) of a consequential artefact.
// AI suggestions and drafts never become final without one of these records.
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import { advisoryRevisions, conformityDeclarations, decisionApprovals, memberships, incidentReports, risks, riskRevisions, scopeAssessments, technicalDocumentVersions, type ApprovalSubject } from "../db/schema";
import { can } from "../domain/roles";
import { audit, ServiceError, type Actor } from "./core";
import { scopeDigest } from "./inventory";

async function subject(tx: Tx, type: ApprovalSubject, id: string): Promise<{ digest: string; author: string }> {
  if (type === "risk_revision") {
    const [r] = await tx.select({ digest: riskRevisions.digest, author: riskRevisions.actorUserId }).from(riskRevisions).where(eq(riskRevisions.id, id));
    if (r) return r;
  } else if (type === "technical_document_version") {
    const [r] = await tx.select({ digest: technicalDocumentVersions.digest, author: technicalDocumentVersions.actorUserId }).from(technicalDocumentVersions).where(eq(technicalDocumentVersions.id, id));
    if (r) return r;
  } else if (type === "incident_report") {
    const [r] = await tx.select({ digest: incidentReports.digest, author: incidentReports.actorUserId }).from(incidentReports).where(eq(incidentReports.id, id));
    if (r) return r;
  } else if (type === "conformity_declaration") {
    const [r] = await tx.select({ digest: conformityDeclarations.digest, author: conformityDeclarations.actorUserId }).from(conformityDeclarations).where(eq(conformityDeclarations.id, id));
    if (r) return r;
  } else if (type === "security_advisory") {
    const [r] = await tx.select({ digest: advisoryRevisions.digest, author: advisoryRevisions.actorUserId }).from(advisoryRevisions).where(eq(advisoryRevisions.id, id));
    if (r) return r;
  } else if (type === "scope_assessment") {
    const [r] = await tx.select().from(scopeAssessments).where(eq(scopeAssessments.id, id));
    if (r) return { digest: scopeDigest(r), author: r.actorUserId };
  }
  throw new ServiceError("Item to approve not found.", "not_found");
}

/** Number of members who hold approval rights (separation of duties needs at least two). */
async function approverCount(orgId: string) {
  const [{ n }] = await systemDb()
    .select({ n: sql<number>`count(*)::int` })
    .from(memberships)
    .where(and(eq(memberships.organizationId, orgId), inArray(memberships.role, ["OWNER", "ADMIN", "SECURITY"])));
  return n;
}

export async function decide(
  tx: Tx,
  actor: Actor,
  subjectType: ApprovalSubject,
  subjectId: string,
  input: { decision: "approved" | "rejected"; expectedDigest: string; comment?: string },
) {
  if (!actor.userId || !actor.role || !can(actor.role, "framework.approve")) throw new ServiceError("Your role cannot approve this.", "forbidden");
  const { digest, author } = await subject(tx, subjectType, subjectId);
  // Separation of duties: authors cannot approve their own work unless they are the
  // only approver in the organization (then it is recorded as a self-approval).
  const selfApproval = author === actor.userId;
  if (selfApproval && input.decision === "approved" && (await approverCount(actor.orgId)) > 1)
    throw new ServiceError("Another approver must review this: you authored this version.", "forbidden");
  if (digest !== input.expectedDigest) throw new ServiceError("This item changed while you were reviewing it. Reload and review again.", "conflict");
  const [row] = await tx
    .insert(decisionApprovals)
    .values({
      organizationId: actor.orgId,
      subjectType,
      subjectId,
      subjectDigest: digest,
      decision: input.decision,
      comment: (input.comment ?? "").trim().slice(0, 4000),
      actorUserId: actor.userId,
      actorRole: actor.role,
    })
    .returning();
  if (subjectType === "risk_revision") {
    const [rev] = await tx.select().from(riskRevisions).where(eq(riskRevisions.id, subjectId));
    const [risk] = await tx.select().from(risks).where(eq(risks.id, rev.riskId));
    if (risk.currentRevision === rev.revision)
      await tx.update(risks).set({ status: input.decision === "approved" ? "approved" : "draft", updatedAt: new Date() }).where(eq(risks.id, risk.id));
  }
  await audit(tx, actor, `${subjectType}.${input.decision}`, subjectType, subjectId, { digest, ...(selfApproval ? { selfApproval: true } : {}) });
  return row;
}

export async function approvalsFor(tx: Tx, subjectType: ApprovalSubject, subjectId: string) {
  return tx
    .select()
    .from(decisionApprovals)
    .where(and(eq(decisionApprovals.subjectType, subjectType), eq(decisionApprovals.subjectId, subjectId)))
    .orderBy(desc(decisionApprovals.createdAt));
}
