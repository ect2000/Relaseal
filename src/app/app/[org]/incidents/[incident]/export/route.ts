import { NextResponse, type NextRequest } from "next/server";
import { requireOrg } from "@/server/auth/route-guard";
import { withOrg } from "@/server/db/client";
import { loadIncident } from "@/server/services/incidents";
import { ServiceError } from "@/server/services/core";
import { SRP_PORTAL } from "@/server/compliance/reporting";

/** Reporting package: case, timeline, affected releases, latest drafts and approvals. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ org: string; incident: string }> }) {
  const { org, incident } = await params;
  const ctx = await requireOrg(org);
  const site = req.headers.get("sec-fetch-site");
  if (!ctx || !/^[0-9a-f-]{36}$/i.test(incident)) return NextResponse.json({ error: "not_found" }, { status: 404 });
  if (site && site !== "same-origin" && site !== "none") return NextResponse.json({ error: "cross_site" }, { status: 403 });
  try {
    const v = await withOrg(ctx.org.id, (tx) => loadIncident(tx, incident));
    const body = {
      schema: "relaseal.incident-package/v1",
      generatedAt: new Date().toISOString(),
      notice: `Prepared for human review and manual submission via the ENISA Single Reporting Platform (${SRP_PORTAL}). Relaseal does not submit reports.`,
      case: {
        reference: v.incident.reference,
        kind: v.incident.kind,
        title: v.incident.title,
        status: v.incident.status,
        vulnerabilityId: v.incident.vulnerabilityId,
        awareAt: v.incident.awareAt.toISOString(),
        correctiveMeasureAt: v.incident.correctiveMeasureAt?.toISOString() ?? null,
        notificationSubmittedAt: v.incident.notificationSubmittedAt?.toISOString() ?? null,
        summary: v.incident.summary,
      },
      deadlines: v.deadlines.map((d) => ({ stage: d.stage, reference: d.reference, due: d.due?.toISOString() ?? null, basis: d.basis })),
      affectedReleases: v.affected.map((a) => ({ product: a.productName, version: a.version, commit: a.commitSha })),
      findings: v.findings.map((f) => ({ vulnerability: f.vulnerabilityId, component: `${f.component}@${f.version}`, severity: f.severity, status: f.status, fixedVersions: f.fixedVersions })),
      reports: [...v.latestByStage.values()].map((r) => {
        const a = v.approvals.get(r.id)?.[0];
        return { stage: r.stage, revision: r.revision, digest: r.digest, content: r.content, approved: a?.decision === "approved" && a.subjectDigest === r.digest };
      }),
      timeline: v.events.map((e) => ({ kind: e.kind, at: e.occurredAt.toISOString(), body: e.body })),
    };
    const name = `${v.incident.reference}.package.json`.replace(/[^A-Za-z0-9._-]/g, "_");
    return new NextResponse(JSON.stringify(body, null, 2), {
      headers: { "Content-Type": "application/json", "Content-Disposition": `attachment; filename="${name}"`, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
    });
  } catch (e) {
    if (e instanceof ServiceError && e.code === "not_found") return NextResponse.json({ error: "not_found" }, { status: 404 });
    throw e;
  }
}
