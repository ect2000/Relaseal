// Product-security incident and vulnerability cases with Article 14 deadlines and
// reporting drafts. Relaseal never submits to authorities; humans submit via the
// ENISA Single Reporting Platform and record the submission here.
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import {
  componentVersions,
  components,
  incidentEvents,
  incidentReleases,
  incidentReports,
  incidents,
  products,
  releases,
  vulnerabilities,
  vulnerabilityDecisions,
  vulnerabilityOccurrences,
  type IncidentKindDb,
  type ReportStage,
} from "../db/schema";
import { contentDigest } from "../domain/canonical";
import { deadlines, STAGES, USER_NOTICE, type StageDef } from "../compliance/reporting";
import { STATUS_LABEL } from "../domain/vex";
import { audit, ServiceError, type Actor } from "./core";
import { approvalsFor } from "./approvals";
import { emitEvent } from "./events";

const KINDS: IncidentKindDb[] = ["actively_exploited_vulnerability", "severe_incident", "vulnerability_case"];

export function stagesFor(kind: IncidentKindDb): StageDef[] {
  return kind === "vulnerability_case" ? [USER_NOTICE] : [...STAGES[kind], USER_NOTICE];
}

/** Releases (any product) whose findings include the vulnerability id or one of its aliases. */
async function releasesForVulnerability(tx: Tx, vulnId: string) {
  return tx
    .selectDistinct({ releaseId: vulnerabilityOccurrences.releaseId })
    .from(vulnerabilityOccurrences)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
    .where(sql`${vulnerabilities.id} = ${vulnId} or ${vulnId} = any(${vulnerabilities.aliases})`);
}

export async function createIncident(
  tx: Tx,
  actor: Actor,
  input: { kind: string; title: string; awareAt: string; vulnerabilityId?: string; summary?: string; ownerUserId?: string | null },
) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const kind = KINDS.find((k) => k === input.kind);
  if (!kind) throw new ServiceError("Choose a case type.");
  const title = input.title.trim();
  if (title.length < 3) throw new ServiceError("Give the case a title.");
  const awareAt = new Date(input.awareAt);
  if (Number.isNaN(awareAt.getTime()) || awareAt.getTime() > Date.now() + 60_000) throw new ServiceError("Awareness time must be a valid time, not in the future.");
  const vulnerabilityId = input.vulnerabilityId?.trim().slice(0, 100) || null;
  await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`incident-ref:${actor.orgId}`}, 0))`);
  const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(incidents);
  const reference = `INC-${awareAt.getUTCFullYear()}-${String(n + 1).padStart(3, "0")}`;
  const [row] = await tx
    .insert(incidents)
    .values({ organizationId: actor.orgId, reference, kind, title, awareAt, vulnerabilityId, summary: (input.summary ?? "").trim().slice(0, 8000), ownerUserId: input.ownerUserId || actor.userId, createdBy: actor.userId })
    .returning();
  await tx.insert(incidentEvents).values({ organizationId: actor.orgId, incidentId: row.id, kind: "opened", body: `Case opened. Awareness: ${awareAt.toISOString()}`, occurredAt: awareAt, actorUserId: actor.userId });
  if (vulnerabilityId) {
    const affected = await releasesForVulnerability(tx, vulnerabilityId);
    if (affected.length) {
      await tx.insert(incidentReleases).values(affected.map((a) => ({ incidentId: row.id, organizationId: actor.orgId, releaseId: a.releaseId, addedBy: actor.userId }))).onConflictDoNothing();
      await tx.insert(incidentEvents).values({ organizationId: actor.orgId, incidentId: row.id, kind: "scope", body: `${affected.length} affected release(s) linked automatically from findings for ${vulnerabilityId}.`, actorUserId: actor.userId });
    }
  }
  await audit(tx, actor, "incident.created", "incident", row.id, { reference, kind, vulnerabilityId });
  await emitEvent(tx, actor.orgId, "incident.created", { incidentId: row.id, reference, kind, title, vulnerabilityId, awareAt: awareAt.toISOString() });
  return row;
}

export async function addIncidentEvent(tx: Tx, actor: Actor, incidentId: string, input: { kind: string; body: string; occurredAt?: string }) {
  const allowed = ["note", "assessment", "mitigation", "communication", "submitted_early_warning", "submitted_notification", "submitted_final_report", "submitted_intermediate", "users_informed", "corrective_measure_available", "status"];
  const kind = allowed.find((k) => k === input.kind);
  if (!kind) throw new ServiceError("Unknown event type.");
  const body = input.body.trim().slice(0, 8000);
  const occurredAt = input.occurredAt ? new Date(input.occurredAt) : new Date();
  if (Number.isNaN(occurredAt.getTime())) throw new ServiceError("Invalid time.");
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId)).for("update");
  if (!inc) throw new ServiceError("Case not found.", "not_found");
  await tx.insert(incidentEvents).values({ organizationId: actor.orgId, incidentId, kind, body, occurredAt, actorUserId: actor.userId });
  const patch: Partial<typeof incidents.$inferInsert> = {};
  if (kind === "corrective_measure_available" && !inc.correctiveMeasureAt) patch.correctiveMeasureAt = occurredAt;
  if (kind === "submitted_notification" && !inc.notificationSubmittedAt) patch.notificationSubmittedAt = occurredAt;
  if (kind.startsWith("submitted_") && inc.status === "open") patch.status = "reporting";
  if (Object.keys(patch).length) await tx.update(incidents).set(patch).where(eq(incidents.id, incidentId));
  await audit(tx, actor, `incident.${kind}`, "incident", incidentId, { occurredAt: occurredAt.toISOString() });
}

export async function setIncidentStatus(tx: Tx, actor: Actor, incidentId: string, status: string) {
  const s = (["open", "reporting", "monitoring", "closed"] as const).find((x) => x === status);
  if (!s) throw new ServiceError("Unknown status.");
  const rows = await tx.update(incidents).set({ status: s }).where(eq(incidents.id, incidentId)).returning({ id: incidents.id });
  if (!rows.length) throw new ServiceError("Case not found.", "not_found");
  await tx.insert(incidentEvents).values({ organizationId: actor.orgId, incidentId, kind: "status", body: `Status changed to ${s}.`, actorUserId: actor.userId });
  await audit(tx, actor, "incident.status_changed", "incident", incidentId, { status: s });
}

export async function linkIncidentRelease(tx: Tx, actor: Actor, incidentId: string, releaseId: string) {
  const [inc] = await tx.select({ id: incidents.id }).from(incidents).where(eq(incidents.id, incidentId));
  const [rel] = await tx.select({ id: releases.id }).from(releases).where(eq(releases.id, releaseId));
  if (!inc || !rel) throw new ServiceError("Case or release not found.", "not_found");
  await tx.insert(incidentReleases).values({ incidentId, organizationId: actor.orgId, releaseId, addedBy: actor.userId }).onConflictDoNothing();
  await audit(tx, actor, "incident.release_linked", "incident", incidentId, { releaseId });
}

export async function loadIncident(tx: Tx, incidentId: string) {
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId));
  if (!inc) throw new ServiceError("Case not found.", "not_found");
  const affected = await tx
    .select({ releaseId: releases.id, version: releases.version, productName: products.name, productSlug: products.slug, commitSha: releases.commitSha })
    .from(incidentReleases)
    .innerJoin(releases, eq(releases.id, incidentReleases.releaseId))
    .innerJoin(products, eq(products.id, releases.productId))
    .where(eq(incidentReleases.incidentId, incidentId));
  const events = await tx.select().from(incidentEvents).where(eq(incidentEvents.incidentId, incidentId)).orderBy(incidentEvents.occurredAt);
  const reports = await tx.select().from(incidentReports).where(eq(incidentReports.incidentId, incidentId)).orderBy(desc(incidentReports.revision));
  const latestByStage = new Map<string, (typeof reports)[number]>();
  for (const r of reports) if (!latestByStage.has(r.stage)) latestByStage.set(r.stage, r);
  const approvals = new Map<string, Awaited<ReturnType<typeof approvalsFor>>>();
  for (const r of latestByStage.values()) approvals.set(r.id, await approvalsFor(tx, "incident_report", r.id));
  // Technical context from the evidence graph.
  const findings =
    inc.vulnerabilityId && affected.length
      ? await tx
          .select({
            releaseId: vulnerabilityOccurrences.releaseId,
            vulnerabilityId: vulnerabilityOccurrences.vulnerabilityId,
            status: vulnerabilityOccurrences.status,
            fixedVersions: vulnerabilityOccurrences.fixedVersions,
            component: components.name,
            version: componentVersions.version,
            severity: vulnerabilities.severity,
            summary: vulnerabilities.summary,
            occurrenceId: vulnerabilityOccurrences.id,
          })
          .from(vulnerabilityOccurrences)
          .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
          .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
          .innerJoin(components, eq(components.id, componentVersions.componentId))
          .where(
            and(
              inArray(vulnerabilityOccurrences.releaseId, affected.map((a) => a.releaseId)),
              sql`(${vulnerabilities.id} = ${inc.vulnerabilityId} or ${inc.vulnerabilityId} = any(${vulnerabilities.aliases}))`,
            ),
          )
      : [];
  const decisions = findings.length
    ? await tx.select().from(vulnerabilityDecisions).where(inArray(vulnerabilityDecisions.occurrenceId, findings.map((f) => f.occurrenceId))).orderBy(desc(vulnerabilityDecisions.createdAt))
    : [];
  return {
    incident: inc,
    affected,
    events,
    reports,
    latestByStage,
    approvals,
    findings: findings.map((f) => ({ ...f, decision: decisions.find((d) => d.occurrenceId === f.occurrenceId) ?? null })),
    deadlines: deadlines({ kind: inc.kind, awareAt: inc.awareAt, correctiveMeasureAt: inc.correctiveMeasureAt, notificationSubmittedAt: inc.notificationSubmittedAt }),
    stages: stagesFor(inc.kind),
  };
}

/** Prefills a report stage from the case and the evidence graph. Humans edit before saving. */
export function prefill(view: Awaited<ReturnType<typeof loadIncident>>, stage: ReportStage): Record<string, string> {
  const i = view.incident;
  const productsLine = [...new Set(view.affected.map((a) => a.productName))].join(", ");
  const releasesLine = view.affected.map((a) => `${a.productName} ${a.version}`).join(", ");
  const comp = [...new Set(view.findings.map((f) => `${f.component}@${f.version}`))].join(", ");
  const fixes = [...new Set(view.findings.flatMap((f) => f.fixedVersions))].join(", ");
  const decisions = view.findings
    .filter((f) => f.decision)
    .map((f) => `${f.vulnerabilityId} in ${f.component}@${f.version}: ${STATUS_LABEL[f.status]} — ${f.decision!.impactStatement ?? f.decision!.actionStatement}`)
    .join("\n");
  const mitigations = view.events.filter((e) => e.kind === "mitigation" || e.kind === "corrective_measure_available").map((e) => e.body).join("\n");
  const base: Record<string, string> = {
    summary: `${i.title}${i.vulnerabilityId ? ` (${i.vulnerabilityId})` : ""}. Affected: ${releasesLine || "to be determined"}.`,
    product: productsLine ? `${productsLine}. Affected releases: ${releasesLine}.` : "",
    nature: [i.summary, comp ? `Vulnerable component(s): ${comp}.` : "", view.findings[0]?.summary ?? ""].filter(Boolean).join("\n"),
    measures_taken: [mitigations, decisions].filter(Boolean).join("\n"),
    user_measures: fixes ? `Update to a release that includes the fixed component version(s): ${fixes}.` : "",
    description: [i.summary, view.findings[0]?.summary ?? "", view.findings[0] ? `Severity (source): ${view.findings[0].severity}.` : ""].filter(Boolean).join("\n"),
    update: fixes ? `Fixed component version(s): ${fixes}.` : "",
    mitigations,
    initial_assessment: i.summary,
  };
  const fields = stagesFor(i.kind).find((s) => s.stage === stage)?.fields ?? [];
  return Object.fromEntries(fields.map((f) => [f.key, base[f.key] ?? ""]));
}

export async function saveReport(tx: Tx, actor: Actor, incidentId: string, stage: string, content: Record<string, string>) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const [inc] = await tx.select().from(incidents).where(eq(incidents.id, incidentId)).for("update");
  if (!inc) throw new ServiceError("Case not found.", "not_found");
  const def = stagesFor(inc.kind).find((s) => s.stage === stage);
  if (!def) throw new ServiceError("This report stage does not apply to the case type.");
  const clean = Object.fromEntries(def.fields.map((f) => [f.key, String(content[f.key] ?? "").trim().slice(0, 8000)]));
  const [{ n }] = await tx
    .select({ n: sql<number>`coalesce(max(${incidentReports.revision}), 0)::int` })
    .from(incidentReports)
    .where(and(eq(incidentReports.incidentId, incidentId), eq(incidentReports.stage, def.stage)));
  const revision = n + 1;
  const digest = contentDigest({ incident: incidentId, stage: def.stage, revision, content: clean });
  const [row] = await tx
    .insert(incidentReports)
    .values({ organizationId: actor.orgId, incidentId, stage: def.stage, revision, content: clean, digest, actorUserId: actor.userId })
    .returning();
  await audit(tx, actor, "incident.report_saved", "incident_report", row.id, { incidentId, stage: def.stage, revision, digest });
  return row;
}

export async function listIncidents(tx: Tx) {
  const rows = await tx.select().from(incidents).orderBy(desc(incidents.awareAt));
  return rows.map((i) => ({ ...i, deadlines: deadlines({ kind: i.kind, awareAt: i.awareAt, correctiveMeasureAt: i.correctiveMeasureAt, notificationSubmittedAt: i.notificationSubmittedAt }) }));
}
