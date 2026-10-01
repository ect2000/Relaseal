import { and, asc, desc, eq } from "drizzle-orm";
import type { Tx } from "../db/client";
import { componentVersions, components, releases, sbomComponents, sboms } from "../db/schema";
import { diffReleases, type ReleaseSnapshot } from "../domain/diff";
import { previousRelease } from "../domain/versions";
import { STATUS_LABEL } from "../domain/vex";
import { PASSPORT_SCHEMA } from "../domain/passport";
import { loadPassport, type PassportView } from "./passport";
import { ServiceError } from "./core";

export async function latestSbomComponents(tx: Tx, releaseId: string) {
  const [sbom] = await tx
    .select({ id: sboms.id })
    .from(sboms)
    .where(and(eq(sboms.releaseId, releaseId), eq(sboms.status, "parsed")))
    .orderBy(desc(sboms.createdAt))
    .limit(1);
  if (!sbom) return null;
  const rows = await tx
    .select({
      identity: components.identity,
      name: components.name,
      ecosystem: components.ecosystem,
      version: componentVersions.version,
      purl: componentVersions.purl,
      licenses: sbomComponents.licenses,
      supplier: sbomComponents.supplier,
    })
    .from(sbomComponents)
    .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .where(eq(sbomComponents.sbomId, sbom.id))
    .orderBy(asc(components.name));
  return { sbomId: sbom.id, rows };
}

export async function loadSnapshot(tx: Tx, releaseId: string): Promise<{ snapshot: ReleaseSnapshot; passport: PassportView }> {
  const passport = await loadPassport(tx, releaseId);
  const comps = await latestSbomComponents(tx, releaseId);
  return {
    passport,
    snapshot: {
      version: passport.release.version,
      hasSbom: !!comps,
      components: (comps?.rows ?? []).map((c) => ({ identity: c.identity, name: c.name, version: c.version, licenses: c.licenses })),
      findings: passport.findings.map((f) => ({
        vulnerabilityId: f.vulnerabilityId,
        componentIdentity: f.componentIdentity,
        componentVersion: f.componentVersion,
        severity: f.severity,
        status: f.status,
      })),
      checks: passport.checks.map((c) => ({ name: c.name, category: c.category, conclusion: c.conclusion })),
      evidence: passport.evidence.map((e) => ({ type: e.type, source: e.source, externalId: e.externalId, title: e.title, contentHash: e.contentHash })),
    },
  };
}

export async function releaseDiff(tx: Tx, fromId: string, toId: string) {
  const [a, b] = await Promise.all([loadSnapshot(tx, fromId), loadSnapshot(tx, toId)]);
  if (a.passport.product.id !== b.passport.product.id) throw new ServiceError("Releases belong to different products.");
  return { from: a.passport, to: b.passport, diff: diffReleases(a.snapshot, b.snapshot) };
}

export async function previousReleaseId(tx: Tx, productId: string, version: string) {
  const rows = await tx.select({ id: releases.id, version: releases.version, publishedAt: releases.publishedAt }).from(releases).where(eq(releases.productId, productId));
  return previousRelease(rows, version)?.id ?? null;
}

/** relaseal.passport/v1 JSON export. Anyone can recompute `digest` = sha256(JCS(verification.basis)). */
export function passportExport(p: PassportView, generatedBy: { name: string; email: string }) {
  return {
    schema: PASSPORT_SCHEMA,
    generatedAt: new Date().toISOString(),
    generatedBy: { name: generatedBy.name, email: generatedBy.email },
    notice:
      "Technical evidence record produced by Relaseal from the listed sources. It is not a certificate, a conformity assessment or a legal determination of compliance with any regulation.",
    digest: p.digest,
    verification: {
      algorithm: "sha256",
      canonicalization: "JSON with lexicographically sorted keys and no whitespace (RFC 8785 style)",
      basis: p.basis,
    },
    product: { id: p.product.id, name: p.product.name, type: p.product.productType },
    release: {
      id: p.release.id,
      version: p.release.version,
      tag: p.release.tagName,
      commit: p.release.commitSha,
      publishedAt: p.release.publishedAt?.toISOString() ?? null,
      prerelease: p.release.isPrerelease,
      url: p.release.htmlUrl,
      repository: p.repository ? { provider: p.repository.provider, fullName: p.repository.fullName, url: p.repository.htmlUrl } : null,
    },
    completeness: {
      percent: p.completeness.percent,
      complete: p.completeness.complete,
      required: p.completeness.required,
      definition: "floor(complete requirements / configured requirements × 100). Relaseal's technical metric, not a compliance score.",
      items: p.completeness.items.map((i) => ({ key: i.key, label: i.label, state: i.state, detail: i.detail })),
    },
    builds: p.builds.map((b) => ({ provider: b.provider, id: b.externalId, name: b.name, runNumber: b.runNumber, conclusion: b.conclusion, url: b.htmlUrl, completedAt: b.completedAt?.toISOString() ?? null })),
    artifacts: p.artifacts.map((a) => ({ name: a.name, sizeBytes: a.sizeBytes, url: a.downloadUrl, hashes: a.hashes.map((h) => ({ algorithm: h.algorithm, value: h.value, source: h.source })) })),
    sboms: p.sboms.map((s) => ({ format: s.format, specVersion: s.specVersion, sha256: s.rawSha256, components: s.componentCount, tool: s.tool, source: s.source, file: s.sourceRef, status: s.status, importedAt: s.createdAt.toISOString() })),
    vulnerabilities: {
      scan: p.latestScan ? { provider: p.latestScan.provider, status: p.latestScan.status, completedAt: p.latestScan.completedAt?.toISOString() ?? null, componentsQueried: p.latestScan.componentsQueried } : null,
      findings: p.findings.map((f) => ({
        id: f.vulnerabilityId,
        aliases: f.aliases,
        severity: f.severity,
        component: f.componentIdentity,
        version: f.componentVersion,
        purl: f.purl,
        status: f.status,
        statusLabel: STATUS_LABEL[f.status],
        fixedVersions: f.fixedVersions,
        decision: f.decisions[0]
          ? {
              vexStatus: f.decisions[0].vexStatus,
              justification: f.decisions[0].justification,
              impactStatement: f.decisions[0].impactStatement,
              actionStatement: f.decisions[0].actionStatement,
              ticketUrl: f.decisions[0].ticketUrl,
              decidedAt: f.decisions[0].createdAt.toISOString(),
              decidedBy: f.decisions[0].actorUserId,
            }
          : null,
        decisionHistory: f.decisions.length,
      })),
    },
    checks: p.checks.map((c) => ({ name: c.name, category: c.category, conclusion: c.conclusion, url: c.htmlUrl })),
    riskReview: p.riskReviews[0]
      ? { outcome: p.riskReviews[0].outcome, summary: p.riskReviews[0].summary, residualRisks: p.riskReviews[0].residualRisks, reviewedAt: p.riskReviews[0].createdAt.toISOString(), reviewer: p.riskReviews[0].actorUserId }
      : null,
    approvals: p.approvals.map((a) => ({ decision: a.decision, digest: a.passportDigest, role: a.actorRole, approver: a.actorUserId, comment: a.comment, at: a.createdAt.toISOString(), current: a.passportDigest === p.digest })),
    evidence: p.evidence.map((e) => ({
      id: e.id,
      type: e.type,
      title: e.title,
      source: e.source,
      sourceType: e.sourceType,
      externalId: e.externalId,
      sourceUrl: e.sourceUrl,
      sourceTimestamp: e.sourceTimestamp?.toISOString() ?? null,
      capturedAt: e.capturedAt.toISOString(),
      contentHash: e.contentHash,
      content: e.normalized,
    })),
  };
}

/** CycloneDX 1.6 VEX document for the release's latest decisions. */
export function cyclonedxVex(p: PassportView) {
  const justMap: Record<string, string> = {
    component_not_present: "code_not_present",
    vulnerable_code_not_present: "code_not_present",
    vulnerable_code_not_in_execute_path: "code_not_reachable",
    vulnerable_code_cannot_be_controlled_by_adversary: "protected_by_mitigating_control",
    inline_mitigations_already_exist: "protected_by_mitigating_control",
  };
  const stateMap: Record<string, string> = { under_investigation: "in_triage", affected: "exploitable", not_affected: "not_affected", fixed: "resolved" };
  const subject = `${p.product.slug}@${p.release.version}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: "application", name: "Relaseal" }] },
      component: { type: "application", name: p.product.name, version: p.release.version, "bom-ref": subject },
    },
    vulnerabilities: p.findings
      .filter((f) => f.decisions[0])
      .map((f) => {
        const d = f.decisions[0];
        return {
          id: f.vulnerabilityId,
          source: { name: f.source.toUpperCase(), url: `https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerabilityId)}` },
          references: f.aliases.map((a) => ({ id: a, source: { name: a.startsWith("CVE-") ? "NVD" : "OSV" } })),
          analysis: {
            state: stateMap[d.vexStatus],
            ...(d.justification ? { justification: justMap[d.justification] } : {}),
            ...(d.impactStatement || d.actionStatement ? { detail: d.impactStatement ?? d.actionStatement } : {}),
            ...(d.status === "AFFECTED" || d.status === "ACCEPTED_RISK" ? { response: [d.status === "ACCEPTED_RISK" ? "will_not_fix" : "update"] } : {}),
            lastUpdated: d.createdAt.toISOString(),
          },
          affects: [{ ref: f.purl ?? `${f.componentIdentity}@${f.componentVersion}` }],
        };
      }),
  };
}
