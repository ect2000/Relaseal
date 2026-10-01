// Imports vulnerability scanner reports (Trivy, Grype, Snyk CLI, Dependency-Track FPF)
// into the normalized vulnerability model. Pure parsing; matching to the release's SBOM
// components happens in services/scanner-import.ts.
import type { VulnerabilityRecord } from "./types";

export type ScannerTool = "trivy" | "grype" | "snyk" | "dependency-track";

export interface ScannerFinding {
  purl: string | null;
  name: string;
  version: string;
  record: VulnerabilityRecord;
}

export interface ScannerReport {
  tool: ScannerTool;
  toolVersion: string | null;
  target: string | null;
  findings: ScannerFinding[];
}

export class ScannerFormatError extends Error {}

type J = Record<string, unknown>;
const s = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : null);
const o = (v: unknown): J => (v && typeof v === "object" && !Array.isArray(v) ? (v as J) : {});
const a = (v: unknown): J[] => (Array.isArray(v) ? (v as J[]) : []);
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const date = (v: unknown) => {
  const d = typeof v === "string" ? new Date(v) : null;
  return d && !Number.isNaN(d.getTime()) ? d : null;
};

export function severityOf(raw: unknown): VulnerabilityRecord["severity"] {
  const v = String(raw ?? "").toUpperCase();
  if (v === "CRITICAL" || v === "HIGH" || v === "MEDIUM" || v === "LOW") return v;
  if (v === "MODERATE") return "MEDIUM";
  if (v === "NEGLIGIBLE" || v === "INFO" || v === "INFORMATIONAL") return "LOW";
  return "UNKNOWN";
}

const uniq = (xs: string[]) => [...new Set(xs.filter(Boolean))];
const MAX_FINDINGS = 20_000;

function rec(id: string, p: Partial<VulnerabilityRecord>): VulnerabilityRecord {
  return {
    id,
    aliases: uniq((p.aliases ?? []).filter((x) => x !== id)),
    summary: p.summary ? p.summary.slice(0, 1000) : null,
    severity: p.severity ?? "UNKNOWN",
    cvssVector: p.cvssVector ?? null,
    publishedAt: p.publishedAt ?? null,
    modifiedAt: p.modifiedAt ?? null,
    referenceUrls: uniq(p.referenceUrls ?? []).filter((u) => /^https?:\/\//.test(u)).slice(0, 20),
    fixedVersions: uniq(p.fixedVersions ?? []).slice(0, 20),
  };
}

function trivy(doc: J): ScannerReport {
  const findings: ScannerFinding[] = [];
  for (const r of a(doc.Results)) {
    for (const v of a(r.Vulnerabilities)) {
      const id = s(v.VulnerabilityID);
      const name = s(v.PkgName);
      const version = s(v.InstalledVersion);
      if (!id || !name || !version) continue;
      const cvss = Object.values(o(v.CVSS)).map(o).find((c) => s(c.V3Vector));
      findings.push({
        purl: s(o(v.PkgIdentifier).PURL),
        name,
        version,
        record: rec(id, {
          aliases: strs(v.VendorIDs),
          summary: s(v.Title) ?? s(v.Description),
          severity: severityOf(v.Severity),
          cvssVector: cvss ? s(cvss.V3Vector) : null,
          publishedAt: date(v.PublishedDate),
          modifiedAt: date(v.LastModifiedDate),
          referenceUrls: [s(v.PrimaryURL) ?? "", ...strs(v.References)],
          fixedVersions: (s(v.FixedVersion) ?? "").split(/,\s*/),
        }),
      });
    }
  }
  return { tool: "trivy", toolVersion: s(o(doc.Trivy).Version), target: s(doc.ArtifactName), findings };
}

function grype(doc: J): ScannerReport {
  const findings: ScannerFinding[] = [];
  for (const m of a(doc.matches)) {
    const v = o(m.vulnerability);
    const art = o(m.artifact);
    const id = s(v.id);
    const name = s(art.name);
    const version = s(art.version);
    if (!id || !name || !version) continue;
    const related = a(m.relatedVulnerabilities);
    const cvss = [...a(v.cvss), ...related.flatMap((r) => a(r.cvss))].find((c) => String(c.version ?? "").startsWith("3"));
    findings.push({
      purl: s(art.purl),
      name,
      version,
      record: rec(id, {
        aliases: related.map((r) => s(r.id) ?? ""),
        summary: s(v.description) ?? related.map((r) => s(r.description)).find(Boolean) ?? null,
        severity: severityOf(v.severity),
        cvssVector: cvss ? s(cvss.vector) : null,
        referenceUrls: [s(v.dataSource) ?? "", ...strs(v.urls)],
        fixedVersions: strs(o(v.fix).versions),
      }),
    });
  }
  return { tool: "grype", toolVersion: s(o(doc.descriptor).version), target: s(o(o(doc.source).target).userInput) ?? s(o(doc.source).target), findings };
}

function snyk(doc: J | J[]): ScannerReport {
  const projects = Array.isArray(doc) ? doc : [doc];
  const findings: ScannerFinding[] = [];
  for (const p of projects) {
    for (const v of a(p.vulnerabilities)) {
      const ids = o(v.identifiers);
      const cves = strs(ids.CVE);
      const id = cves[0] ?? s(v.id);
      const name = s(v.packageName) ?? s(v.name);
      const version = s(v.version);
      if (!id || !name || !version) continue;
      findings.push({
        purl: null,
        name,
        version,
        record: rec(id, {
          aliases: [s(v.id) ?? "", ...cves.slice(1), ...strs(ids.GHSA)],
          summary: s(v.title),
          severity: severityOf(v.nvdSeverity ?? v.severity),
          cvssVector: s(v.CVSSv3),
          publishedAt: date(v.publicationTime),
          modifiedAt: date(v.modificationTime),
          referenceUrls: a(v.references).map((r) => s(r.url) ?? ""),
          fixedVersions: strs(v.fixedIn),
        }),
      });
    }
  }
  return { tool: "snyk", toolVersion: null, target: s(projects[0]?.projectName) ?? s(projects[0]?.displayTargetFile), findings };
}

function dependencyTrack(doc: J): ScannerReport {
  const findings: ScannerFinding[] = [];
  for (const f of a(doc.findings)) {
    const c = o(f.component);
    const v = o(f.vulnerability);
    const id = s(v.vulnId);
    const name = s(c.name);
    const version = s(c.version);
    if (!id || !name || !version) continue;
    const aliases = a(v.aliases).flatMap((al) => Object.values(al).filter((x): x is string => typeof x === "string"));
    findings.push({
      purl: s(c.purl),
      name,
      version,
      record: rec(id, {
        aliases,
        summary: s(v.title) ?? s(v.description),
        severity: severityOf(v.severity),
        cvssVector: s(v.cvssV3Vector),
        publishedAt: date(v.published),
        referenceUrls: [],
        fixedVersions: [],
      }),
    });
  }
  return { tool: "dependency-track", toolVersion: s(o(doc.meta).version), target: s(o(doc.project).name), findings };
}

/** Detects the report format and parses it. */
export function parseScannerReport(raw: string): ScannerReport {
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw new ScannerFormatError("The report is not valid JSON. Export it with the scanner's JSON output (e.g. trivy --format json).");
  }
  let report: ScannerReport;
  const d = o(doc);
  if (Array.isArray(doc) && doc.some((p) => Array.isArray(o(p).vulnerabilities))) report = snyk(doc as J[]);
  else if (Array.isArray(d.Results) || typeof d.SchemaVersion === "number") report = trivy(d);
  else if (Array.isArray(d.matches)) report = grype(d);
  else if (Array.isArray(d.findings) && (o(d.meta).application === "Dependency-Track" || "project" in d)) report = dependencyTrack(d);
  else if (Array.isArray(d.vulnerabilities) && ("packageManager" in d || "projectName" in d || "ok" in d)) report = snyk(d);
  else throw new ScannerFormatError("Unrecognized report. Supported: Trivy JSON, Grype JSON, Snyk CLI JSON (--json), Dependency-Track Finding Packaging Format.");
  if (report.findings.length > MAX_FINDINGS) throw new ScannerFormatError(`The report has more than ${MAX_FINDINGS} findings.`);
  return report;
}

/** Key used to match a scanner finding to an SBOM component. */
export function matchKeys(f: { purl: string | null; name: string; version: string }): string[] {
  const keys: string[] = [];
  if (f.purl) keys.push(`purl:${f.purl.split("?")[0].split("#")[0].toLowerCase()}`);
  const name = f.name.toLowerCase();
  keys.push(`nv:${name}@${f.version}`);
  // Maven "group:artifact" and scoped/namespaced names also match on the last segment.
  const short = name.split(/[:/]/).pop()!;
  if (short !== name) keys.push(`nv:${short}@${f.version}`);
  return keys;
}
