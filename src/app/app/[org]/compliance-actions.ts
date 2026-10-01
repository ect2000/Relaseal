"use server";
import { redirect } from "next/navigation";
import { createHash } from "node:crypto";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../_lib/run";
import { ServiceError } from "@/server/services/core";
import { updateProductProfile, addVariant, setSupportPolicy, setReleaseSupport, recordScopeAssessment } from "@/server/services/inventory";
import { updateMapping, linkEvidence, unlinkEvidence } from "@/server/services/compliance";
import { attachDocument } from "@/server/services/governance";
import { saveRisk, setRiskStatus } from "@/server/services/risks";
import { decide } from "@/server/services/approvals";
import { saveTechnicalFileVersion } from "@/server/services/techfile";
import { createIncident, addIncidentEvent, saveReport, setIncidentStatus, linkIncidentRelease, recordSubmission } from "@/server/services/incidents";
import type { ActionState } from "@/components/app/forms";
import type { ApprovalSubject } from "@/server/db/schema";

const REQ = /^[A-Z0-9-]{3,40}$/;
const reqId = (v: string) => {
  if (!REQ.test(v)) throw new ServiceError("Invalid requirement.");
  return v;
};

export async function profileAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) =>
      updateProductProfile(tx, actor, uuid(productId), {
        name: text(data, "name", 120),
        description: text(data, "description", 2000),
        intendedPurpose: text(data, "intendedPurpose", 4000),
        manufacturerName: text(data, "manufacturerName", 200),
        manufacturerAddress: text(data, "manufacturerAddress", 500),
        securityContact: text(data, "securityContact", 320),
        cvdPolicyUrl: text(data, "cvdPolicyUrl", 2048),
        markets: data.getAll("markets").map(String),
        distribution: data.getAll("distribution").map(String),
        remoteDataProcessing: text(data, "remoteDataProcessing", 8),
      }),
    );
    return "Product profile saved.";
  });
}

export async function variantAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => addVariant(tx, actor, uuid(productId), { name: text(data, "name", 120), description: text(data, "description", 2000), hardware: data.get("hardware") === "on" }));
    return "Variant added.";
  });
}

export async function supportPolicyAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "release.approve", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) =>
      setSupportPolicy(tx, actor, uuid(productId), {
        supportStart: text(data, "supportStart", 10),
        supportEnd: text(data, "supportEnd", 10),
        updatePolicy: text(data, "updatePolicy", 8000),
        rationale: text(data, "rationale", 8000),
        endDatePublished: data.get("endDatePublished") === "on",
        releaseRule: text(data, "releaseRule", 40),
      }),
    );
    return "Support policy recorded (previous versions are kept).";
  });
}

export async function releaseSupportAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "release.approve", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => setReleaseSupport(tx, actor, uuid(releaseId), { supportEnd: text(data, "supportEnd", 10) || null, note: text(data, "note", 1000) }));
    return "Release support updated.";
  });
}

export async function scopeAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const answers: Record<string, string> = {};
    for (const [k, v] of data.entries()) if (k.startsWith("q_")) answers[k.slice(2)] = String(v);
    const a = await withOrg(actor.orgId, (tx) => recordScopeAssessment(tx, actor, uuid(productId), answers, data.getAll("categories").map(String)));
    return `Assessment recorded: ${a.outcome.replace(/_/g, " ").toLowerCase()}.`;
  });
}

export async function mappingAction(slug: string, productId: string, requirementId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const owner = text(data, "ownerUserId", 64);
    await withOrg(actor.orgId, (tx) =>
      updateMapping(tx, actor, uuid(productId), reqId(requirementId), {
        status: text(data, "status", 40),
        notes: text(data, "notes", 8000),
        notApplicableReason: text(data, "notApplicableReason", 4000),
        ownerUserId: owner ? uuid(owner) : null,
        reviewDue: text(data, "reviewDue", 10) || null,
      }),
    );
    return "Requirement updated.";
  });
}

export async function linkEvidenceAction(slug: string, productId: string, requirementId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => linkEvidence(tx, actor, uuid(productId), reqId(requirementId), uuid(text(data, "evidenceId", 64))));
    return "Evidence linked.";
  });
}

export async function unlinkEvidenceAction(slug: string, productId: string, requirementId: string, evidenceId: string, _: ActionState, _d: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => unlinkEvidence(tx, actor, uuid(productId), reqId(requirementId), uuid(evidenceId)));
    return "Evidence unlinked.";
  });
}

export async function productDocumentAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_c, actor) => {
    const file = data.get("file");
    let fileName: string | null = null,
      fileSha256: string | null = null;
    if (file instanceof File && file.size > 0) {
      if (file.size > 4 * 1024 * 1024) throw new ServiceError("Files are limited to 4 MB. Link larger documents instead.");
      fileName = file.name.slice(0, 200);
      fileSha256 = createHash("sha256").update(Buffer.from(await file.arrayBuffer())).digest("hex");
    }
    await withOrg(actor.orgId, (tx) =>
      attachDocument(tx, actor, null, {
        productId: uuid(productId),
        title: text(data, "title", 200),
        kind: text(data, "kind", 40),
        url: text(data, "url", 2048) || null,
        content: text(data, "content", 20000) || null,
        fileName,
        fileSha256,
      }),
    );
    return "Product evidence attached.";
  });
}

export async function riskAction(slug: string, productId: string, riskId: string | null, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const f = (k: string, m = 4000) => text(data, k, m);
    await withOrg(actor.orgId, (tx) =>
      saveRisk(tx, actor, uuid(productId), riskId ? uuid(riskId) : null, {
        title: f("title", 200),
        asset: f("asset", 500),
        threat: f("threat", 1000),
        scenario: f("scenario"),
        impact: f("impact", 2),
        likelihood: f("likelihood", 2),
        existingControls: f("existingControls"),
        mitigation: f("mitigation"),
        treatment: f("treatment", 20),
        residualImpact: f("residualImpact", 2),
        residualLikelihood: f("residualLikelihood", 2),
        owner: f("owner", 200),
        requirements: data.getAll("requirements").map(String),
        methodology: f("methodology", 300),
      }),
    );
    return riskId ? "New revision saved; the risk needs review again." : "Risk added.";
  });
}

export async function riskStatusAction(slug: string, riskId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const s = text(data, "status", 20);
    if (s !== "in_review" && s !== "retired" && s !== "draft") throw new ServiceError("Unknown status.");
    await withOrg(actor.orgId, (tx) => setRiskStatus(tx, actor, uuid(riskId), s));
    return "Status updated.";
  });
}

export async function decideAction(slug: string, subjectType: ApprovalSubject, subjectId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.approve", async (_c, actor) => {
    const decision = text(data, "decision", 10) === "rejected" ? "rejected" : "approved";
    await withOrg(actor.orgId, (tx) => decide(tx, actor, subjectType, uuid(subjectId), { decision, expectedDigest: text(data, "digest", 80), comment: text(data, "comment", 4000) }));
    return decision === "approved" ? "Approved at this exact version." : "Rejected.";
  });
}

export async function technicalFileAction(slug: string, productId: string, keys: string[], _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const human = Object.fromEntries(keys.map((k) => [k, text(data, `human_${k}`, 20000)]));
    const v = await withOrg(actor.orgId, (tx) => saveTechnicalFileVersion(tx, actor, uuid(productId), human, text(data, "changeNote", 1000)));
    return `Version ${v.version} saved. It needs approval before it counts as approved documentation.`;
  });
}

export async function createIncidentAction(slug: string, _: ActionState, data: FormData): Promise<ActionState> {
  let id = "";
  const res = await run(slug, "framework.manage", async (_c, actor) => {
    const awareLocal = text(data, "awareAt", 40);
    const row = await withOrg(actor.orgId, (tx) =>
      createIncident(tx, actor, {
        kind: text(data, "kind", 40),
        title: text(data, "title", 200),
        awareAt: awareLocal ? new Date(awareLocal).toISOString() : "",
        vulnerabilityId: text(data, "vulnerabilityId", 100),
        summary: text(data, "summary", 8000),
      }),
    );
    id = row.id;
  });
  if (res?.ok && id) redirect(`/app/${slug}/incidents/${id}`);
  return res;
}

export async function incidentEventAction(slug: string, incidentId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const at = text(data, "occurredAt", 40);
    await withOrg(actor.orgId, (tx) =>
      addIncidentEvent(tx, actor, uuid(incidentId), { kind: text(data, "kind", 40), body: text(data, "body", 8000), occurredAt: at ? new Date(at).toISOString() : undefined }),
    );
    return "Timeline updated.";
  });
}

export async function incidentStatusAction(slug: string, incidentId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => setIncidentStatus(tx, actor, uuid(incidentId), text(data, "status", 20)));
    return "Status updated.";
  });
}

export async function incidentReleaseAction(slug: string, incidentId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => linkIncidentRelease(tx, actor, uuid(incidentId), uuid(text(data, "releaseId", 64))));
    return "Release linked.";
  });
}

export async function reportAction(slug: string, incidentId: string, stage: string, keys: string[], _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const content = Object.fromEntries(keys.map((k) => [k, text(data, `f_${k}`, 8000)]));
    const r = await withOrg(actor.orgId, (tx) => saveReport(tx, actor, uuid(incidentId), stage, content));
    return `Draft revision ${r.revision} saved. Approve it before submitting in the ENISA portal.`;
  });
}

export async function submissionAction(slug: string, incidentId: string, stage: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const at = text(data, "submittedAt", 40);
    const r = await withOrg(actor.orgId, (tx) =>
      recordSubmission(tx, actor, uuid(incidentId), {
        stage,
        submittedAt: at ? new Date(at).toISOString() : null,
        externalReference: text(data, "reference", 100),
        pecReasons: text(data, "pecReasons", 4000),
        note: text(data, "note", 4000),
      }),
    );
    return r.channel === "users" ? "Recorded: impacted users informed." : `Recorded: submitted to the ENISA SRP (notification ${r.externalReference}).`;
  });
}
