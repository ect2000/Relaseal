// Release Passport read model. One loader feeds the UI, exports, approvals and diffs,
// so the digest a user approves is exactly the digest that gets exported.
import { and, asc, desc, eq, inArray } from "drizzle-orm";
import type { Tx } from "../db/client";
import {
  approvals,
  artifactHashes,
  artifacts,
  builds,
  checkRuns,
  componentVersions,
  components,
  evidence,
  products,
  releases,
  repositories,
  riskReviews,
  sboms,
  vulnerabilities,
  vulnerabilityDecisions,
  vulnerabilityOccurrences,
  vulnerabilityScans,
} from "../db/schema";
import { computeCompleteness } from "../domain/completeness";
import { digestBasis, passportDigest } from "../domain/passport";
import { ServiceError } from "./core";

export async function loadPassport(tx: Tx, releaseId: string) {
  const [rel] = await tx.select().from(releases).where(eq(releases.id, releaseId)).limit(1);
  if (!rel) throw new ServiceError("Release not found.", "not_found");
  const [product] = await tx.select().from(products).where(eq(products.id, rel.productId));
  const [repo] = rel.repositoryId ? await tx.select().from(repositories).where(eq(repositories.id, rel.repositoryId)) : [];

  const [ev, buildRows, checkRows, artifactRows, sbomRows, scans, riskRows, approvalRows] = await Promise.all([
    tx.select().from(evidence).where(and(eq(evidence.releaseId, releaseId), eq(evidence.status, "active"))).orderBy(asc(evidence.type), asc(evidence.capturedAt)),
    tx.select().from(builds).where(eq(builds.releaseId, releaseId)).orderBy(desc(builds.startedAt)),
    tx.select().from(checkRuns).where(eq(checkRuns.releaseId, releaseId)).orderBy(asc(checkRuns.category), asc(checkRuns.name)),
    tx.select().from(artifacts).where(eq(artifacts.releaseId, releaseId)).orderBy(asc(artifacts.name)),
    tx.select().from(sboms).where(eq(sboms.releaseId, releaseId)).orderBy(desc(sboms.createdAt)),
    tx.select().from(vulnerabilityScans).where(eq(vulnerabilityScans.releaseId, releaseId)).orderBy(desc(vulnerabilityScans.startedAt)).limit(10),
    tx.select().from(riskReviews).where(eq(riskReviews.releaseId, releaseId)).orderBy(desc(riskReviews.createdAt)),
    tx.select().from(approvals).where(eq(approvals.releaseId, releaseId)).orderBy(desc(approvals.createdAt)),
  ]);

  const hashes = artifactRows.length
    ? await tx.select().from(artifactHashes).where(inArray(artifactHashes.artifactId, artifactRows.map((a) => a.id)))
    : [];
  const artifactsWithHashes = artifactRows.map((a) => ({ ...a, hashes: hashes.filter((h) => h.artifactId === a.id) }));

  const latestScan = scans[0] ?? null;
  const latestCompleted = scans.find((s) => s.status === "completed") ?? null;
  const occurrences = latestCompleted
    ? await tx
        .select({
          id: vulnerabilityOccurrences.id,
          status: vulnerabilityOccurrences.status,
          statusUpdatedAt: vulnerabilityOccurrences.statusUpdatedAt,
          firstDetectedAt: vulnerabilityOccurrences.firstDetectedAt,
          fixedVersions: vulnerabilityOccurrences.fixedVersions,
          source: vulnerabilityOccurrences.source,
          vulnerabilityId: vulnerabilities.id,
          aliases: vulnerabilities.aliases,
          summary: vulnerabilities.summary,
          severity: vulnerabilities.severity,
          referenceUrls: vulnerabilities.referenceUrls,
          componentName: components.name,
          componentIdentity: components.identity,
          componentVersion: componentVersions.version,
          purl: componentVersions.purl,
        })
        .from(vulnerabilityOccurrences)
        .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
        .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
        .innerJoin(components, eq(components.id, componentVersions.componentId))
        .where(and(eq(vulnerabilityOccurrences.releaseId, releaseId), eq(vulnerabilityOccurrences.lastScanId, latestCompleted.id)))
    : [];
  const decisions = occurrences.length
    ? await tx
        .select()
        .from(vulnerabilityDecisions)
        .where(inArray(vulnerabilityDecisions.occurrenceId, occurrences.map((o) => o.id)))
        .orderBy(desc(vulnerabilityDecisions.createdAt))
    : [];
  const sevRank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 } as const;
  const findings = occurrences
    .map((o) => ({ ...o, decisions: decisions.filter((d) => d.occurrenceId === o.id) }))
    .sort((a, b) => sevRank[a.severity] - sevRank[b.severity] || a.vulnerabilityId.localeCompare(b.vulnerabilityId));

  const basis = digestBasis({
    productId: rel.productId,
    version: rel.version,
    tag: rel.tagName,
    commit: rel.commitSha,
    policy: product.requiredEvidence,
    evidence: ev,
  });
  const digest = passportDigest(basis);
  const securityChecks = checkRows.filter((c) => c.category === "security" && c.status === "completed");
  const completeness = computeCompleteness(product.requiredEvidence, {
    tagName: rel.tagName,
    commitSha: rel.commitSha,
    builds: buildRows.filter((b) => b.status === "completed"),
    artifactsWithSha256: artifactsWithHashes.filter((a) => a.hashes.some((h) => h.algorithm === "sha256")).length,
    sboms: sbomRows,
    latestScan: latestScan ? { sbomId: latestScan.sbomId, status: latestScan.status } : null,
    occurrences: findings,
    securityChecks,
    securityTestDocuments: ev.filter((e) => e.type === "DOCUMENT" && (e.normalized as { kind?: string }).kind === "security_test").length,
    latestRiskReview: riskRows[0] ?? null,
    latestApproval: approvalRows[0] ?? null,
    currentDigest: digest,
    provenance: (() => {
      const att = ev.filter((e) => (e.type === "PROVENANCE" || e.type === "SIGNATURE") && (e.normalized as { verified?: boolean }).verified);
      const n = (e: (typeof att)[number]) => e.normalized as { commitMatches?: boolean | null; subjectMatches?: boolean | null };
      return {
        verified: att.length,
        matching: att.filter((e) => n(e).commitMatches === true || n(e).subjectMatches === true).length,
        mismatching: att.filter((e) => n(e).commitMatches === false).length,
      };
    })(),
  });

  return {
    release: rel,
    product,
    repository: repo ?? null,
    evidence: ev,
    builds: buildRows,
    checks: checkRows,
    artifacts: artifactsWithHashes,
    sboms: sbomRows,
    scans,
    latestScan,
    findings,
    riskReviews: riskRows,
    approvals: approvalRows,
    basis,
    digest,
    completeness,
  };
}

export type PassportView = Awaited<ReturnType<typeof loadPassport>>;
