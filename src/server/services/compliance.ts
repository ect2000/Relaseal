// Compliance engine service: catalogue sync, product facts from the evidence graph,
// requirement view (requirement → controls → evidence) and the human workflow on top.
import { and, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import {
  controlRequirements,
  controls,
  decisionApprovals,
  evidence,
  evidenceLinks,
  frameworks,
  incidentReleases,
  incidents,
  products,
  releases,
  requirementMappingEvents,
  requirementMappings,
  requirements,
  risks,
  scopeAssessments,
  supportPolicies,
  technicalDocuments,
  technicalDocumentVersions,
} from "../db/schema";
import { CRA, CRA_REQUIREMENTS } from "../compliance/cra";
import { CONTROLS } from "../compliance/controls";
import { evaluateControl, suggestStatus, type EvidenceFact, type ProductFacts } from "../compliance/evaluate";
import { MAPPING_STATUSES, type ControlResult, type MappingStatus } from "../compliance/types";
import { contentDigest } from "../domain/canonical";
import { computeSupport } from "../domain/support";
import { sortReleases } from "../domain/versions";
import { assertProduct, audit, ServiceError, type Actor } from "./core";
import { loadPassport } from "./passport";

export const FRAMEWORKS = [{ def: CRA, requirements: CRA_REQUIREMENTS }];
const CATALOG_DIGEST = contentDigest({ f: FRAMEWORKS, c: CONTROLS });
let syncedDigest: string | null = null;

/** Upserts the code-owned catalogue (frameworks, requirements, controls) once per process. */
export async function ensureCatalog() {
  if (syncedDigest === CATALOG_DIGEST) return;
  await systemDb().transaction(async (tx) => {
    for (const { def, requirements: reqs } of FRAMEWORKS) {
      await tx
        .insert(frameworks)
        .values({ id: def.id, name: def.name, version: def.version, officialTitle: def.officialTitle, officialUrl: def.officialUrl, sourceConsulted: def.sourceConsulted })
        .onConflictDoUpdate({ target: frameworks.id, set: { name: def.name, version: def.version, officialTitle: def.officialTitle, officialUrl: def.officialUrl, sourceConsulted: def.sourceConsulted } });
      for (const r of reqs)
        await tx
          .insert(requirements)
          .values({ id: r.id, frameworkId: r.frameworkId, reference: r.reference, title: r.title, description: r.description, category: r.category, officialUrl: r.officialUrl, appliesFrom: r.appliesFrom, sort: r.sort })
          .onConflictDoUpdate({ target: requirements.id, set: { reference: r.reference, title: r.title, description: r.description, category: r.category, officialUrl: r.officialUrl, appliesFrom: r.appliesFrom, sort: r.sort } });
    }
    for (const c of CONTROLS) {
      await tx
        .insert(controls)
        .values({ id: c.id, title: c.title, description: c.description, evidenceRule: c.rule, freshnessDays: c.freshnessDays ?? null })
        .onConflictDoUpdate({ target: controls.id, set: { title: c.title, description: c.description, evidenceRule: c.rule, freshnessDays: c.freshnessDays ?? null } });
      await tx.delete(controlRequirements).where(eq(controlRequirements.controlId, c.id));
      await tx.insert(controlRequirements).values(c.requirements.map((r) => ({ controlId: c.id, requirementId: r })));
    }
  });
  syncedDigest = CATALOG_DIGEST;
}

const today = (d = new Date()) => d.toISOString().slice(0, 10);

/** Gathers everything the control rules need, from the product's evidence graph. */
export async function productFacts(tx: Tx, productId: string, now = new Date()): Promise<ProductFacts & { supportTable: ReturnType<typeof computeSupport> }> {
  const [product] = await tx.select().from(products).where(eq(products.id, productId));
  if (!product) throw new ServiceError("Product not found.", "not_found");
  const rels = await tx
    .select({ id: releases.id, version: releases.version, publishedAt: releases.publishedAt, supportEnd: releases.supportEnd })
    .from(releases)
    .where(eq(releases.productId, productId));
  const ordered = sortReleases(rels);
  const [policy] = await tx.select().from(supportPolicies).where(eq(supportPolicies.productId, productId)).orderBy(desc(supportPolicies.createdAt)).limit(1);
  const supportTable = computeSupport(policy ? { supportStart: policy.supportStart, supportEnd: policy.supportEnd, releaseRule: policy.releaseRule } : null, rels, today(now));

  let latestRelease: ProductFacts["latestRelease"] = null;
  if (ordered[0]) {
    const p = await loadPassport(tx, ordered[0].id);
    latestRelease = {
      version: p.release.version,
      items: Object.fromEntries(p.completeness.items.map((i) => [i.key, i.state])),
      evidence: p.evidence.map((e) => ({ id: e.id, type: e.type, title: e.title, capturedAt: e.capturedAt, normalized: e.normalized as Record<string, unknown>, releaseVersion: p.release.version })),
    };
  }
  const supportedIds = supportTable.filter((s) => s.supported).map((s) => s.id);
  const evTypes = supportedIds.length
    ? await tx
        .selectDistinct({ releaseId: evidence.releaseId, type: evidence.type })
        .from(evidence)
        .where(and(inArray(evidence.releaseId, supportedIds), eq(evidence.status, "active")))
    : [];
  const docs = await tx
    .select({ id: evidence.id, type: evidence.type, title: evidence.title, capturedAt: evidence.capturedAt, normalized: evidence.normalized, releaseId: evidence.releaseId })
    .from(evidence)
    .where(and(eq(evidence.productId, productId), eq(evidence.type, "DOCUMENT"), eq(evidence.status, "active")));
  const versionOf = new Map(rels.map((r) => [r.id, r.version]));
  const [riskCounts] = await tx
    .select({ total: sql<number>`count(*) filter (where ${risks.status} <> 'retired')::int`, approved: sql<number>`count(*) filter (where ${risks.status} = 'approved')::int` })
    .from(risks)
    .where(eq(risks.productId, productId));
  const tf = await technicalFileState(tx, productId);
  const [scope] = await tx.select().from(scopeAssessments).where(eq(scopeAssessments.productId, productId)).orderBy(desc(scopeAssessments.createdAt)).limit(1);
  const inc = rels.length
    ? await tx
        .selectDistinct({ id: incidents.id, status: incidents.status, owner: incidents.ownerUserId })
        .from(incidents)
        .innerJoin(incidentReleases, eq(incidentReleases.incidentId, incidents.id))
        .where(inArray(incidentReleases.releaseId, rels.map((r) => r.id)))
    : [];
  const open = inc.filter((i) => i.status !== "closed");
  return {
    now,
    latestRelease,
    supportedReleases: supportTable
      .filter((s) => s.supported)
      .map((s) => ({ version: s.version, evidenceTypes: evTypes.filter((e) => e.releaseId === s.id).map((e) => e.type) })),
    product: { securityContact: product.securityContact, cvdPolicyUrl: product.cvdPolicyUrl, intendedPurpose: product.intendedPurpose, manufacturerName: product.manufacturerName },
    supportPolicy: policy ? { supportStart: policy.supportStart, supportEnd: policy.supportEnd, rationale: policy.rationale, endDatePublished: policy.endDatePublished } : null,
    risks: { approved: riskCounts?.approved ?? 0, total: riskCounts?.total ?? 0 },
    technicalFile: tf,
    documents: docs.map((d) => ({ ...d, normalized: d.normalized as Record<string, unknown>, releaseVersion: d.releaseId ? versionOf.get(d.releaseId) ?? null : null })),
    scopeAssessment: scope ? { outcome: scope.outcome, createdAt: scope.createdAt } : null,
    incidents: { open: open.length, total: inc.length, ownerAssigned: open.every((i) => !!i.owner) },
    supportTable,
  };
}

export async function technicalFileState(tx: Tx, productId: string, frameworkId = CRA.id) {
  const [doc] = await tx
    .select()
    .from(technicalDocuments)
    .where(and(eq(technicalDocuments.productId, productId), eq(technicalDocuments.frameworkId, frameworkId)));
  if (!doc || !doc.currentVersion) return { exists: !!doc, approved: false, version: doc?.currentVersion ?? null };
  const [v] = await tx
    .select()
    .from(technicalDocumentVersions)
    .where(and(eq(technicalDocumentVersions.documentId, doc.id), eq(technicalDocumentVersions.version, doc.currentVersion)));
  const [a] = v
    ? await tx
        .select()
        .from(decisionApprovals)
        .where(and(eq(decisionApprovals.subjectType, "technical_document_version"), eq(decisionApprovals.subjectId, v.id)))
        .orderBy(desc(decisionApprovals.createdAt))
        .limit(1)
    : [];
  return { exists: true, approved: a?.decision === "approved" && a.subjectDigest === v.digest, version: doc.currentVersion };
}

export interface RequirementRow {
  id: string;
  reference: string;
  title: string;
  description: string;
  category: string;
  officialUrl: string;
  appliesFrom: string | null;
  mapping: typeof requirementMappings.$inferSelect | null;
  controls: (ControlResult & { title: string })[];
  linked: EvidenceFact[];
  suggested: MappingStatus;
}

export async function requirementView(tx: Tx, productId: string, frameworkId = CRA.id) {
  await ensureCatalog();
  const facts = await productFacts(tx, productId);
  const reqs = await tx.select().from(requirements).where(eq(requirements.frameworkId, frameworkId)).orderBy(requirements.sort);
  const links = await tx.select().from(controlRequirements);
  const results = new Map(CONTROLS.map((c) => [c.id, { ...evaluateControl(c, facts), title: c.title }]));
  const mappings = await tx.select().from(requirementMappings).where(eq(requirementMappings.productId, productId));
  const byReq = new Map(mappings.map((m) => [m.requirementId, m]));
  const linked = mappings.length
    ? await tx
        .select({ mappingId: evidenceLinks.entityId, id: evidence.id, type: evidence.type, title: evidence.title, capturedAt: evidence.capturedAt, normalized: evidence.normalized, releaseId: evidence.releaseId })
        .from(evidenceLinks)
        .innerJoin(evidence, eq(evidence.id, evidenceLinks.evidenceId))
        .where(and(eq(evidenceLinks.entityType, "requirement_mapping"), inArray(evidenceLinks.entityId, mappings.map((m) => m.id))))
    : [];
  const rows: RequirementRow[] = reqs.map((r) => {
    const mapping = byReq.get(r.id) ?? null;
    const ctl = links.filter((l) => l.requirementId === r.id).map((l) => results.get(l.controlId)!).filter(Boolean);
    const lk = mapping
      ? linked.filter((l) => l.mappingId === mapping.id).map((l) => ({ id: l.id, type: l.type, title: l.title, capturedAt: l.capturedAt, normalized: l.normalized as Record<string, unknown>, releaseVersion: null }))
      : [];
    return { ...r, mapping, controls: ctl, linked: lk, suggested: suggestStatus(ctl, lk.length) };
  });
  const status = (r: RequirementRow): MappingStatus => r.mapping?.status ?? "NOT_ASSESSED";
  const summary = Object.fromEntries(MAPPING_STATUSES.map((s) => [s, rows.filter((r) => status(r) === s).length])) as Record<MappingStatus, number>;
  return { rows, facts, summary, controls: [...results.values()] };
}

export async function updateMapping(
  tx: Tx,
  actor: Actor,
  productId: string,
  requirementId: string,
  input: { status: string; notes?: string; notApplicableReason?: string; ownerUserId?: string | null; reviewDue?: string | null },
) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  await assertProduct(tx, productId);
  const status = MAPPING_STATUSES.find((s) => s === input.status);
  if (!status) throw new ServiceError("Unknown status.");
  const reason = (input.notApplicableReason ?? "").trim();
  if (status === "NOT_APPLICABLE_WITH_REASON" && reason.length < 10) throw new ServiceError("Explain why the requirement does not apply (at least 10 characters).");
  if (input.reviewDue && !/^\d{4}-\d{2}-\d{2}$/.test(input.reviewDue)) throw new ServiceError("Review date must be YYYY-MM-DD.");
  const [req] = await tx.select({ id: requirements.id }).from(requirements).where(eq(requirements.id, requirementId));
  if (!req) throw new ServiceError("Requirement not found.", "not_found");
  const values = {
    status,
    notes: (input.notes ?? "").trim().slice(0, 8000),
    notApplicableReason: status === "NOT_APPLICABLE_WITH_REASON" ? reason.slice(0, 4000) : null,
    ownerUserId: input.ownerUserId || null,
    reviewDue: input.reviewDue || null,
    updatedBy: actor.userId,
    updatedAt: new Date(),
  };
  const [m] = await tx
    .insert(requirementMappings)
    .values({ organizationId: actor.orgId, productId, requirementId, ...values })
    .onConflictDoUpdate({ target: [requirementMappings.productId, requirementMappings.requirementId], set: values })
    .returning();
  await tx.insert(requirementMappingEvents).values({ organizationId: actor.orgId, mappingId: m.id, snapshot: { ...values, updatedAt: values.updatedAt.toISOString() }, actorUserId: actor.userId });
  await audit(tx, actor, "requirement.updated", "requirement_mapping", m.id, { requirementId, productId, status });
  return m;
}

async function ensureMapping(tx: Tx, actor: Actor, productId: string, requirementId: string) {
  const [existing] = await tx.select().from(requirementMappings).where(and(eq(requirementMappings.productId, productId), eq(requirementMappings.requirementId, requirementId)));
  if (existing) return existing;
  return updateMapping(tx, actor, productId, requirementId, { status: "IN_PROGRESS" });
}

export async function linkEvidence(tx: Tx, actor: Actor, productId: string, requirementId: string, evidenceId: string) {
  const [ev] = await tx.select({ id: evidence.id, productId: evidence.productId }).from(evidence).where(eq(evidence.id, evidenceId));
  if (!ev || ev.productId !== productId) throw new ServiceError("Evidence not found for this product.", "not_found");
  const m = await ensureMapping(tx, actor, productId, requirementId);
  await tx.insert(evidenceLinks).values({ evidenceId, organizationId: actor.orgId, entityType: "requirement_mapping", entityId: m.id }).onConflictDoNothing();
  await tx.insert(requirementMappingEvents).values({ organizationId: actor.orgId, mappingId: m.id, snapshot: { status: m.status, linkedEvidence: evidenceId }, actorUserId: actor.userId! });
  await audit(tx, actor, "requirement.evidence_linked", "requirement_mapping", m.id, { requirementId, evidenceId });
}

export async function unlinkEvidence(tx: Tx, actor: Actor, productId: string, requirementId: string, evidenceId: string) {
  const [m] = await tx.select().from(requirementMappings).where(and(eq(requirementMappings.productId, productId), eq(requirementMappings.requirementId, requirementId)));
  if (!m) throw new ServiceError("Nothing linked.", "not_found");
  await tx
    .delete(evidenceLinks)
    .where(and(eq(evidenceLinks.evidenceId, evidenceId), eq(evidenceLinks.entityType, "requirement_mapping"), eq(evidenceLinks.entityId, m.id)));
  await tx.insert(requirementMappingEvents).values({ organizationId: actor.orgId, mappingId: m.id, snapshot: { status: m.status, unlinkedEvidence: evidenceId }, actorUserId: actor.userId! });
  await audit(tx, actor, "requirement.evidence_unlinked", "requirement_mapping", m.id, { requirementId, evidenceId });
}

export async function mappingHistory(tx: Tx, productId: string, requirementId: string) {
  const [m] = await tx.select().from(requirementMappings).where(and(eq(requirementMappings.productId, productId), eq(requirementMappings.requirementId, requirementId)));
  if (!m) return [];
  return tx.select().from(requirementMappingEvents).where(eq(requirementMappingEvents.mappingId, m.id)).orderBy(desc(requirementMappingEvents.createdAt));
}

/** Product evidence candidates to link (latest first, bounded). */
export async function linkableEvidence(tx: Tx, productId: string, limit = 200) {
  return tx
    .select({ id: evidence.id, type: evidence.type, title: evidence.title, capturedAt: evidence.capturedAt, releaseId: evidence.releaseId, version: releases.version })
    .from(evidence)
    .leftJoin(releases, eq(releases.id, evidence.releaseId))
    .where(and(eq(evidence.productId, productId), eq(evidence.status, "active")))
    .orderBy(desc(evidence.capturedAt))
    .limit(limit);
}

/** Organization-wide status counts per product (for the compliance overview). */
export async function orgCompliance(tx: Tx) {
  await ensureCatalog();
  const prods = await tx.select({ id: products.id, slug: products.slug, name: products.name }).from(products).where(isNull(products.archivedAt)).orderBy(products.name);
  const counts = await tx
    .select({ productId: requirementMappings.productId, status: requirementMappings.status, n: sql<number>`count(*)::int` })
    .from(requirementMappings)
    .groupBy(requirementMappings.productId, requirementMappings.status);
  const total = CRA_REQUIREMENTS.length;
  return prods.map((p) => {
    const c = Object.fromEntries(counts.filter((x) => x.productId === p.id).map((x) => [x.status, x.n])) as Partial<Record<MappingStatus, number>>;
    const assessed = Object.values(c).reduce((a, b) => a + (b ?? 0), 0);
    return { ...p, counts: { ...c, NOT_ASSESSED: total - assessed + (c.NOT_ASSESSED ?? 0) }, total };
  });
}
