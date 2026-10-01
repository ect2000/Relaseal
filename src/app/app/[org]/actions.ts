"use server";
import { createHash } from "node:crypto";
import { redirect } from "next/navigation";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../_lib/run";
import { createProduct, updateRequiredEvidence } from "@/server/services/products";
import { connectRepository, registerRelease } from "@/server/services/sync";
import { providerFor } from "@/server/services/source";
import { importSbom } from "@/server/services/sbom";
import { enqueue } from "@/server/jobs/queue";
import { recordDecision, recordRiskReview, approveRelease, attachDocument } from "@/server/services/governance";
import { addMember, changeMemberRole } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";
import type { Role } from "@/server/db/schema";
import type { DecisionStatus } from "@/server/domain/vex";

const SBOM_UPLOAD_MAX = 4 * 1024 * 1024;

export async function createProductAction(slug: string, _: ActionState, data: FormData): Promise<ActionState> {
  let target = "";
  const res = await run(slug, "product.write", async (_ctx, actor) => {
    const p = await withOrg(actor.orgId, (tx) =>
      createProduct(tx, actor, { name: text(data, "name", 120), description: text(data, "description", 2000), productType: text(data, "productType", 32) }),
    );
    target = `/app/${slug}/products/${p.slug}`;
  });
  if (res?.ok && target) redirect(target);
  return res;
}

export async function connectRepositoryAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const connectionId = text(data, "connectionId", 64) || null;
    const repo = await connectRepository(actor, uuid(productId), text(data, "repository", 300), connectionId ? uuid(connectionId) : null, providerFor);
    return `Connected ${repo.fullName}. Discovering releases…`;
  });
}

export async function syncRepositoryAction(slug: string, repositoryId: string, _: ActionState, _data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => enqueue(tx, actor.orgId, "repository.sync", { repositoryId: uuid(repositoryId) }, { dedupeKey: `sync:${repositoryId}` }));
    return "Sync queued. New releases appear within a minute.";
  });
}

export async function addReleaseAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const repositoryId = text(data, "repositoryId", 64) || null;
    const rel = await registerRelease(actor, {
      productId: uuid(productId),
      version: text(data, "version", 128),
      repositoryId: repositoryId ? uuid(repositoryId) : null,
      tagName: text(data, "tag", 128) || null,
      commitSha: text(data, "commitSha", 40).toLowerCase() || null,
    });
    return `Release ${rel.version} created.`;
  });
}

export async function recollectAction(slug: string, releaseId: string, _: ActionState, _data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => enqueue(tx, actor.orgId, "release.collect", { releaseId: uuid(releaseId) }, { dedupeKey: `collect:${releaseId}` }));
    return "Evidence collection queued.";
  });
}

export async function rescanAction(slug: string, releaseId: string, _: ActionState, _data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => enqueue(tx, actor.orgId, "release.scan", { releaseId: uuid(releaseId) }, { dedupeKey: `scan:${releaseId}` }));
    return "Vulnerability scan queued.";
  });
}

export async function uploadSbomAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const file = data.get("sbom");
    if (!(file instanceof File) || file.size === 0) throw new ServiceError("Choose a CycloneDX or SPDX JSON file.");
    if (file.size > SBOM_UPLOAD_MAX)
      throw new ServiceError("Uploads are limited to 4 MB. Attach larger SBOMs as a release asset; Relaseal imports those automatically.");
    const sbom = await importSbom(actor, uuid(releaseId), await file.text(), { source: "upload", sourceRef: file.name.slice(0, 200) });
    return `SBOM imported: ${sbom.componentCount} components. Vulnerability scan queued.`;
  });
}

export async function decisionAction(slug: string, occurrenceId: string, _: ActionState, data: FormData) {
  return run(slug, "vuln.triage", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) =>
      recordDecision(tx, actor, uuid(occurrenceId), {
        status: text(data, "status", 32) as DecisionStatus,
        justification: text(data, "justification", 64) || null,
        statement: text(data, "statement", 4000),
        ticketUrl: text(data, "ticketUrl", 2048) || null,
      }),
    );
    return "Decision recorded.";
  });
}

export async function riskReviewAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "risk.review", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) =>
      recordRiskReview(tx, actor, uuid(releaseId), { outcome: text(data, "outcome", 40), summary: text(data, "summary", 8000), residualRisks: text(data, "residualRisks", 8000) }),
    );
    return "Risk review recorded.";
  });
}

export async function approvalAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "release.approve", async (_ctx, actor) => {
    const decision = text(data, "decision", 16) === "revoked" ? "revoked" : "approved";
    await withOrg(actor.orgId, (tx) =>
      approveRelease(tx, actor, uuid(releaseId), { decision, comment: text(data, "comment", 4000), expectedDigest: text(data, "digest", 80) }),
    );
    return decision === "approved" ? "Release approved at the current digest." : "Approval revoked.";
  });
}

export async function attachDocumentAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const file = data.get("file");
    let fileName: string | null = null,
      fileSha256: string | null = null;
    if (file instanceof File && file.size > 0) {
      if (file.size > 4 * 1024 * 1024) throw new ServiceError("Files are limited to 4 MB. Link larger documents instead.");
      fileName = file.name.slice(0, 200);
      // Only the fingerprint is stored; the document itself stays with the customer.
      fileSha256 = createHash("sha256").update(Buffer.from(await file.arrayBuffer())).digest("hex");
    }
    await withOrg(actor.orgId, (tx) =>
      attachDocument(tx, actor, uuid(releaseId), {
        title: text(data, "title", 200),
        kind: text(data, "kind", 40),
        url: text(data, "url", 2048) || null,
        content: text(data, "content", 20000) || null,
        fileName,
        fileSha256,
      }),
    );
    return "Evidence attached.";
  });
}

export async function updatePolicyAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => updateRequiredEvidence(tx, actor, uuid(productId), data.getAll("required").map(String)));
    return "Evidence policy updated.";
  });
}

export async function addMemberAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_ctx, actor) => {
    await addMember(actor, text(data, "email", 254), text(data, "role", 16) as Role);
    return "Member added.";
  });
}

export async function changeRoleAction(slug: string, userId: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_ctx, actor) => {
    await changeMemberRole(actor, uuid(userId), text(data, "role", 16) as Role);
    return "Role updated.";
  });
}
