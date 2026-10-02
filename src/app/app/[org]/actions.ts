"use server";
import { createHash } from "node:crypto";
import { redirect } from "next/navigation";
import { eq } from "drizzle-orm";
import { withOrg, type Tx } from "@/server/db/client";
import { releases, repositories, providerConnections } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { run, text, uuid } from "../_lib/run";
import { createProduct, updateRequiredEvidence } from "@/server/services/products";
import { connectRepository, registerRelease } from "@/server/services/sync";
import { providerFor } from "@/server/services/source";
import { importSbom } from "@/server/services/sbom";
import { importScannerReport } from "@/server/services/scanner-import";
import { recordAttestation, registerImage } from "@/server/services/supply-chain";
import { createShare, revokeShare } from "@/server/services/shares";
import type { SecretState } from "./settings/developers/actions";
import { enqueue } from "@/server/jobs/queue";
import { recordDecision, recordRiskReview, approveRelease, attachDocument } from "@/server/services/governance";
import { changeMemberRole, inviteMember, revokeInvitation, setRequireMfa } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";
import type { Role } from "@/server/db/schema";
import type { DecisionStatus } from "@/server/domain/vex";

const SBOM_UPLOAD_MAX = 4 * 1024 * 1024;

/** Confirms the row exists in the caller's organization (RLS) before acting on its id. */
async function mustExist(tx: Tx, table: typeof releases | typeof repositories, id: string) {
  const [row] = await tx.select({ id: table.id }).from(table).where(eq(table.id, id)).limit(1);
  if (!row) throw new ServiceError("Not found.", "not_found");
}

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
    if (connectionId) {
      // Repositories reachable through the GitHub App or a token connection may be private:
      // admins decide which are tracked.
      const [conn] = await withOrg(actor.orgId, (tx) => tx.select({ mode: providerConnections.mode }).from(providerConnections).where(eq(providerConnections.id, uuid(connectionId))));
      if (conn && conn.mode !== "public" && !can(actor.role!, "org.manage"))
        throw new ServiceError("Only admins can connect repositories through an integration.", "forbidden");
    }
    const repo = await connectRepository(actor, uuid(productId), text(data, "repository", 300), connectionId ? uuid(connectionId) : null, providerFor);
    return `Connected ${repo.fullName}. Discovering releases…`;
  });
}

export async function syncRepositoryAction(slug: string, repositoryId: string, _: ActionState, _data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, async (tx) => {
      await mustExist(tx, repositories, uuid(repositoryId));
      await enqueue(tx, actor.orgId, "repository.sync", { repositoryId }, { dedupeKey: `sync:${repositoryId}` });
    });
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
    await withOrg(actor.orgId, async (tx) => {
      await mustExist(tx, releases, uuid(releaseId));
      await enqueue(tx, actor.orgId, "release.collect", { releaseId }, { dedupeKey: `collect:${releaseId}` });
    });
    return "Evidence collection queued.";
  });
}

export async function rescanAction(slug: string, releaseId: string, _: ActionState, _data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    await withOrg(actor.orgId, async (tx) => {
      await mustExist(tx, releases, uuid(releaseId));
      await enqueue(tx, actor.orgId, "release.scan", { releaseId }, { dedupeKey: `scan:${releaseId}` });
    });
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

export async function uploadScanAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const file = data.get("report");
    if (!(file instanceof File) || file.size === 0) throw new ServiceError("Choose a scanner report (JSON).");
    if (file.size > SBOM_UPLOAD_MAX) throw new ServiceError("Uploads here are limited to 4 MB; use the API (16 MB) for larger reports.");
    const r = await importScannerReport(actor, uuid(releaseId), await file.text());
    const extra = r.unmatched ? ` ${r.unmatched} finding(s) did not match a component of the release SBOM (e.g. ${r.unmatchedSample.slice(0, 3).join("; ")}).` : "";
    return `${r.tool} report imported: ${r.findings} finding(s) on SBOM components, ${r.introduced} new.${extra}`;
  });
}

export async function registerImageAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const r = await registerImage(actor, uuid(releaseId), text(data, "reference", 500));
    const verified = r.attestations.filter((a) => a.verified).length;
    const legacy = r.legacyCosignSignature ? " A legacy cosign signature exists (verify it in CI, or sign with --new-bundle-format)." : "";
    return `${r.image} → ${r.digest.slice(0, 19)}…: ${r.attestations.length} bundle(s), ${verified} verified.${legacy}`;
  });
}

export async function uploadBundleAction(slug: string, releaseId: string, _: ActionState, data: FormData) {
  return run(slug, "product.write", async (_ctx, actor) => {
    const file = data.get("bundle");
    if (!(file instanceof File) || file.size === 0) throw new ServiceError("Choose a Sigstore bundle file.");
    if (file.size > 4 * 1024 * 1024) throw new ServiceError("Bundles are limited to 4 MB.");
    const raw = (await file.text()).trim();
    let items: unknown[];
    try {
      items = raw.includes("\n{") && raw.startsWith("{") ? raw.split(/\n+/).filter(Boolean).map((l) => JSON.parse(l)) : [JSON.parse(raw)];
    } catch {
      throw new ServiceError("The file is not JSON.");
    }
    let ok = 0;
    for (const b of items.slice(0, 20)) if ((await recordAttestation(actor, uuid(releaseId), b, "upload")).verified) ok++;
    return `${items.length} bundle(s) processed, ${ok} verified.`;
  });
}

export async function createShareAction(slug: string, productId: string, releaseId: string, _: SecretState, data: FormData): Promise<SecretState> {
  let url = "";
  const res = await run(slug, "framework.approve", async (_ctx, actor) => {
    const days = Number(text(data, "days", 4));
    const r = await withOrg(actor.orgId, (tx) =>
      createShare(tx, actor, {
        productId: uuid(productId),
        releaseId: data.get("latest") === "on" ? null : uuid(releaseId),
        label: text(data, "label", 120),
        days: Number.isFinite(days) && days > 0 ? days : null,
        includeSbom: data.get("sbom") === "on",
        includeVex: data.get("vex") === "on",
        includeDeclaration: data.get("declaration") === "on",
      }),
    );
    url = r.url;
    return "Link created. Copy it now — it is not shown again.";
  });
  return res?.ok ? { ...res, secret: url } : res;
}

export async function revokeShareAction(slug: string, id: string, _: ActionState, _d: FormData) {
  return run(slug, "framework.approve", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => revokeShare(tx, actor, uuid(id)));
    return "Link revoked.";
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
  // Changing what evidence is required changes what an approval means.
  return run(slug, "release.approve", async (_ctx, actor) => {
    await withOrg(actor.orgId, (tx) => updateRequiredEvidence(tx, actor, uuid(productId), data.getAll("required").map(String)));
    return "Evidence policy updated.";
  });
}

export async function inviteMemberAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_ctx, actor) => {
    await inviteMember(actor, text(data, "email", 254), text(data, "role", 16) as Role);
    return "Invitation created. It appears for that person after they sign in with this email.";
  });
}

export async function requireMfaAction(slug: string, value: boolean, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (ctx, actor) => {
    await setRequireMfa(actor, ctx.user.mfa, value);
    return value ? "Two-factor authentication is now required for all members." : "Two-factor authentication is optional.";
  });
}

export async function revokeInvitationAction(slug: string, invitationId: string, _: ActionState, _data: FormData) {
  return run(slug, "org.manage", async (_ctx, actor) => {
    await revokeInvitation(actor, uuid(invitationId));
    return "Invitation revoked.";
  });
}

export async function changeRoleAction(slug: string, userId: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_ctx, actor) => {
    await changeMemberRole(actor, uuid(userId), text(data, "role", 16) as Role);
    return "Role updated.";
  });
}
