// Vulnerability correlation: latest parsed SBOM of a release → provider (OSV) →
// occurrences. Existing occurrences and their decision history are never overwritten;
// a rescan only adds new occurrences and refreshes which scan last saw them.
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { withOrg } from "../db/client";
import {
  componentVersions,
  components,
  releases,
  sbomComponents,
  sboms,
  vulnerabilities,
  vulnerabilityOccurrences,
  vulnerabilityScans,
} from "../db/schema";
import type { VulnerabilityProvider } from "../providers/types";
import { audit, captureEvidence, ServiceError, type Actor } from "./core";
import { emitEvent } from "./events";

export async function scanRelease(actor: Actor, releaseId: string, provider: VulnerabilityProvider) {
  const prep = await withOrg(actor.orgId, async (tx) => {
    const [rel] = await tx.select().from(releases).where(eq(releases.id, releaseId));
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    const [sbom] = await tx
      .select()
      .from(sboms)
      .where(and(eq(sboms.releaseId, releaseId), eq(sboms.status, "parsed")))
      .orderBy(desc(sboms.createdAt))
      .limit(1);
    if (!sbom) return null;
    const comps = await tx
      .selectDistinct({
        cvId: componentVersions.id,
        version: componentVersions.version,
        purl: componentVersions.purl,
        name: components.name,
        ecosystem: components.ecosystem,
        identity: components.identity,
      })
      .from(sbomComponents)
      .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .where(eq(sbomComponents.sbomId, sbom.id));
    const [scan] = await tx
      .insert(vulnerabilityScans)
      .values({ organizationId: actor.orgId, releaseId, sbomId: sbom.id, provider: provider.id, status: "running" })
      .returning();
    return { rel, sbom, comps, scan };
  });
  if (!prep) return { scanned: false as const };
  const { rel, sbom, comps, scan } = prep;
  const queryable = comps.filter((c) => c.version);
  let results;
  try {
    results = await provider.query(queryable.map((c) => ({ purl: c.purl, ecosystem: c.ecosystem, name: c.name, version: c.version })));
  } catch (e) {
    await withOrg(actor.orgId, (tx) =>
      tx
        .update(vulnerabilityScans)
        .set({ status: "failed", error: e instanceof Error ? e.message.slice(0, 500) : "failed", completedAt: new Date() })
        .where(eq(vulnerabilityScans.id, scan.id)),
    );
    throw e;
  }

  return withOrg(actor.orgId, async (tx) => {
    const findings: { vuln: string; identity: string; version: string; severity: string }[] = [];
    let introduced = 0;
    const newFindings: { vulnerability: string; component: string; version: string; severity: string }[] = [];
    for (let i = 0; i < queryable.length; i++) {
      const c = queryable[i];
      for (const v of results[i] ?? []) {
        await tx
          .insert(vulnerabilities)
          .values({
            id: v.id,
            aliases: v.aliases,
            summary: v.summary,
            severity: v.severity,
            cvssVector: v.cvssVector,
            publishedAt: v.publishedAt,
            modifiedAt: v.modifiedAt,
            source: provider.id,
            referenceUrls: v.referenceUrls,
            fetchedAt: new Date(),
          })
          .onConflictDoUpdate({
            target: vulnerabilities.id,
            set: { aliases: v.aliases, summary: v.summary, severity: v.severity, cvssVector: v.cvssVector, modifiedAt: v.modifiedAt, referenceUrls: v.referenceUrls, fetchedAt: new Date() },
          });
        const inserted = await tx
          .insert(vulnerabilityOccurrences)
          .values({
            organizationId: actor.orgId,
            releaseId,
            componentVersionId: c.cvId,
            vulnerabilityId: v.id,
            source: provider.id,
            firstScanId: scan.id,
            lastScanId: scan.id,
            fixedVersions: v.fixedVersions,
          })
          .onConflictDoUpdate({
            target: [vulnerabilityOccurrences.releaseId, vulnerabilityOccurrences.componentVersionId, vulnerabilityOccurrences.vulnerabilityId],
            set: { lastScanId: scan.id, fixedVersions: v.fixedVersions },
          })
          .returning({ id: vulnerabilityOccurrences.id, firstScanId: vulnerabilityOccurrences.firstScanId });
        if (inserted[0]?.firstScanId === scan.id) {
          introduced++;
          newFindings.push({ vulnerability: v.id, component: c.identity, version: c.version, severity: v.severity });
          await audit(tx, actor, "vulnerability.detected", "vulnerability_occurrence", inserted[0].id, {
            vulnerability: v.id,
            component: c.identity,
            version: c.version,
            severity: v.severity,
            releaseId,
          });
        }
        findings.push({ vuln: v.id, identity: c.identity, version: c.version, severity: v.severity });
      }
    }
    await tx
      .update(vulnerabilityScans)
      .set({ status: "completed", componentsQueried: queryable.length, findings: findings.length, completedAt: new Date() })
      .where(eq(vulnerabilityScans.id, scan.id));
    findings.sort((a, b) => (`${a.vuln}|${a.identity}|${a.version}` < `${b.vuln}|${b.identity}|${b.version}` ? -1 : 1));
    await captureEvidence(tx, actor, {
      productId: rel.productId,
      releaseId,
      type: "VULNERABILITY_SCAN",
      title: `Vulnerability snapshot (${provider.id.toUpperCase()}): ${findings.length} finding(s)`,
      source: provider.id,
      sourceType: "vulnerability_query",
      externalId: `sbom:${sbom.rawSha256}`,
      sourceTimestamp: new Date(),
      normalized: {
        provider: provider.id,
        sbomSha256: sbom.rawSha256,
        componentsQueried: queryable.length,
        componentsWithoutVersion: comps.length - queryable.length,
        findings,
      },
      links: [{ entityType: "vulnerability_scan", entityId: scan.id }],
    });
    await audit(tx, actor, "vulnerability.scan_completed", "vulnerability_scan", scan.id, { releaseId, findings: findings.length, introduced });
    if (newFindings.length)
      await emitEvent(tx, actor.orgId, "vulnerability.detected", { releaseId, productId: rel.productId, version: rel.version, findings: newFindings.slice(0, 200), reviewRequired: true });
    return { scanned: true as const, findings: findings.length, introduced };
  });
}

/** Releases (across products) whose latest scan contains a given vulnerability id or alias. */
export async function affectedReleases(orgId: string, vulnId: string) {
  return withOrg(orgId, async (tx) => {
    const ids = (
      await tx
        .select({ id: vulnerabilities.id })
        .from(vulnerabilities)
        .where(sql`${vulnerabilities.id} = ${vulnId} or ${vulnId} = any(${vulnerabilities.aliases})`)
    ).map((r) => r.id);
    if (!ids.length) return [];
    return tx
      .select({ releaseId: vulnerabilityOccurrences.releaseId, status: vulnerabilityOccurrences.status, vulnerabilityId: vulnerabilityOccurrences.vulnerabilityId })
      .from(vulnerabilityOccurrences)
      .where(inArray(vulnerabilityOccurrences.vulnerabilityId, ids));
  });
}
