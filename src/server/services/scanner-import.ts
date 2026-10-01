// Scanner report import: findings from Trivy / Grype / Snyk / Dependency-Track become
// occurrences on the release's SBOM components through the same pipeline as OSV, so
// decisions, VEX, advisories and evidence work identically.
import "server-only";
import { and, arrayOverlaps, desc, eq, inArray, or } from "drizzle-orm";
import { withOrg } from "../db/client";
import { componentVersions, components, sbomComponents, sboms, vulnerabilities } from "../db/schema";
import { matchKeys, parseScannerReport, ScannerFormatError, type ScannerFinding } from "../providers/scanners";
import type { VulnerabilityProvider, VulnerabilityRecord } from "../providers/types";
import { ServiceError, type Actor } from "./core";
import { scanRelease } from "./scan";

export async function importScannerReport(actor: Actor, releaseId: string, raw: string) {
  let report;
  try {
    report = parseScannerReport(raw);
  } catch (e) {
    if (e instanceof ScannerFormatError) throw new ServiceError(e.message);
    throw e;
  }
  const { sbomKeys, existing } = await withOrg(actor.orgId, async (tx) => {
    const [sbom] = await tx.select({ id: sboms.id }).from(sboms).where(and(eq(sboms.releaseId, releaseId), eq(sboms.status, "parsed"))).orderBy(desc(sboms.createdAt)).limit(1);
    if (!sbom) throw new ServiceError("Upload the release SBOM first: scanner findings are matched to its components.");
    const comps = await tx
      .select({ purl: componentVersions.purl, name: components.name, version: componentVersions.version })
      .from(sbomComponents)
      .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .where(eq(sbomComponents.sbomId, sbom.id));
    const keys = new Set(comps.filter((c) => c.version).flatMap((c) => matchKeys({ purl: c.purl, name: c.name, version: c.version! })));
    // Reuse existing vulnerability ids (e.g. OSV's GHSA record) when the scanner reports an alias (CVE).
    const ids = [...new Set(report.findings.flatMap((f) => [f.record.id, ...f.record.aliases]))];
    const rows = ids.length
      ? await tx.select({ id: vulnerabilities.id, aliases: vulnerabilities.aliases }).from(vulnerabilities).where(or(inArray(vulnerabilities.id, ids.slice(0, 5000)), arrayOverlaps(vulnerabilities.aliases, ids.slice(0, 5000))))
      : [];
    return { sbomKeys: keys, existing: rows };
  });

  const canonical = (r: VulnerabilityRecord): VulnerabilityRecord => {
    const all = [r.id, ...r.aliases];
    const hit = existing.find((e) => all.includes(e.id) || e.aliases.some((x) => all.includes(x)));
    if (!hit || hit.id === r.id) return r;
    return { ...r, id: hit.id, aliases: [...new Set([...hit.aliases, ...all])].filter((x) => x !== hit.id) };
  };

  const byKey = new Map<string, VulnerabilityRecord[]>();
  const matched: ScannerFinding[] = [];
  const unmatched: ScannerFinding[] = [];
  for (const f of report.findings) {
    const keys = matchKeys(f).filter((k) => sbomKeys.has(k));
    if (!keys.length) {
      unmatched.push(f);
      continue;
    }
    matched.push(f);
    for (const k of keys) byKey.set(k, [...(byKey.get(k) ?? []), canonical(f.record)]);
  }

  const provider: VulnerabilityProvider = {
    id: report.tool,
    async query(queries) {
      return queries.map((q) => {
        const recs = matchKeys({ purl: q.purl, name: q.name, version: q.version }).flatMap((k) => byKey.get(k) ?? []);
        const seen = new Map<string, VulnerabilityRecord>();
        for (const r of recs) if (!seen.has(r.id)) seen.set(r.id, r);
        return [...seen.values()];
      });
    },
  };
  const result = await scanRelease(actor, releaseId, provider);
  if (!result.scanned) throw new ServiceError("Upload the release SBOM first: scanner findings are matched to its components.");
  return {
    tool: report.tool,
    toolVersion: report.toolVersion,
    reported: report.findings.length,
    matched: matched.length,
    findings: result.findings,
    introduced: result.introduced,
    unmatched: unmatched.length,
    unmatchedSample: unmatched.slice(0, 10).map((f) => `${f.record.id} in ${f.name}@${f.version}`),
  };
}
