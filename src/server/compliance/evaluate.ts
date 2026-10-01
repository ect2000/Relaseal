// Deterministic evaluation of controls against product facts. Pure; the service layer
// gathers facts from the evidence graph.
import type { ControlDef, ControlResult } from "./types";

export interface EvidenceFact {
  id: string;
  type: string;
  title: string;
  capturedAt: Date;
  normalized: Record<string, unknown>;
  releaseVersion: string | null;
}

export interface ProductFacts {
  now: Date;
  latestRelease: {
    version: string;
    items: Record<string, "complete" | "missing" | "attention">;
    evidence: EvidenceFact[];
  } | null;
  supportedReleases: { version: string; evidenceTypes: string[] }[];
  product: { securityContact: string | null; cvdPolicyUrl: string | null; intendedPurpose: string; manufacturerName: string | null };
  supportPolicy: { supportStart: string; supportEnd: string; rationale: string; endDatePublished: boolean } | null;
  risks: { approved: number; total: number };
  technicalFile: { exists: boolean; approved: boolean; version: number | null };
  documents: EvidenceFact[];
  scopeAssessment: { outcome: string; createdAt: Date } | null;
  incidents: { open: number; total: number; ownerAssigned: boolean };
}

const days = (a: Date, b: Date) => Math.floor((a.getTime() - b.getTime()) / 86_400_000);
const pick = (e: EvidenceFact[]) => e.map(({ id, title, type, capturedAt, releaseVersion }) => ({ id, title, type, capturedAt, releaseVersion }));
const freshest = (e: EvidenceFact[]) => (e.length ? new Date(Math.max(...e.map((x) => x.capturedAt.getTime()))) : null);

function yearsBetween(a: string, b: string) {
  return (Date.parse(b) - Date.parse(a)) / (365.25 * 86_400_000);
}

export function evaluateControl(c: ControlDef, f: ProductFacts): ControlResult {
  const base = { controlId: c.id, evidence: [] as ControlResult["evidence"], freshestAt: null as Date | null };
  const r = c.rule;
  switch (r.kind) {
    case "latest_release_evidence": {
      if (!f.latestRelease) return { ...base, state: "missing", detail: "No release tracked yet" };
      const ev = f.latestRelease.evidence.filter((e) => e.type === r.evidenceType && (!r.filter || String(e.normalized[r.filter.field]) === r.filter.equals));
      if (!ev.length) return { ...base, state: "missing", detail: `No ${r.evidenceType.toLowerCase().replace(/_/g, " ")} for ${f.latestRelease.version}` };
      const at = freshest(ev)!;
      const stale = c.freshnessDays !== undefined && days(f.now, at) > c.freshnessDays;
      return {
        ...base,
        evidence: pick(ev),
        freshestAt: at,
        state: stale ? "partial" : "satisfied",
        detail: stale ? `Latest evidence is ${days(f.now, at)} days old (limit ${c.freshnessDays})` : `Present for ${f.latestRelease.version}`,
      };
    }
    case "latest_release_item": {
      if (!f.latestRelease) return { ...base, state: "missing", detail: "No release tracked yet" };
      const s = f.latestRelease.items[r.item];
      const ev = f.latestRelease.evidence;
      const relevant = ev.filter((e) =>
        r.item === "vulnerability_review" ? e.type === "VULNERABILITY_DECISION" || e.type === "VULNERABILITY_SCAN"
        : r.item === "security_tests" ? e.type === "CHECK_RUN" || e.type === "DOCUMENT"
        : r.item === "artifact_hash" ? e.type === "ARTIFACT" || e.type === "CI_RUN"
        : r.item === "approval" ? e.type === "APPROVAL" || e.type === "RISK_REVIEW"
        : false,
      );
      if (s === undefined) return { ...base, state: "manual", detail: `"${r.item}" is not part of this product's evidence policy` };
      return {
        ...base,
        evidence: pick(relevant.slice(0, 20)),
        freshestAt: freshest(relevant),
        state: s === "complete" ? "satisfied" : s === "attention" ? "partial" : "missing",
        detail: `${f.latestRelease.version}: ${s}`,
      };
    }
    case "supported_releases_evidence": {
      if (!f.supportedReleases.length) return { ...base, state: "missing", detail: "No supported releases (define a support policy)" };
      const ok = f.supportedReleases.filter((x) => x.evidenceTypes.includes(r.evidenceType));
      const state = ok.length === f.supportedReleases.length ? "satisfied" : ok.length ? "partial" : "missing";
      const missing = f.supportedReleases.filter((x) => !x.evidenceTypes.includes(r.evidenceType)).map((x) => x.version);
      return { ...base, state, detail: state === "satisfied" ? `${ok.length} supported release(s) covered` : `Missing for ${missing.slice(0, 5).join(", ")}${missing.length > 5 ? "…" : ""}` };
    }
    case "product_field": {
      const v = f.product[r.field];
      return { ...base, state: v && String(v).trim() ? "satisfied" : "missing", detail: v && String(v).trim() ? "Recorded on the product" : "Not recorded on the product" };
    }
    case "support_policy": {
      const p = f.supportPolicy;
      if (!p) return { ...base, state: "missing", detail: "No support policy recorded" };
      const problems: string[] = [];
      for (const req of r.require) {
        if (req === "rationale" && p.rationale.trim().length < 20) problems.push("rationale missing");
        if (req === "end_date_published" && !p.endDatePublished) problems.push("end date not marked as published");
        if (req === "min_five_years_or_rationale" && yearsBetween(p.supportStart, p.supportEnd) < 4.99 && p.rationale.trim().length < 20)
          problems.push("period under five years without documented expected-use rationale");
      }
      return { ...base, state: problems.length ? "partial" : "satisfied", detail: problems.length ? problems.join("; ") : `Supported ${p.supportStart} → ${p.supportEnd}` };
    }
    case "risk_register":
      if (!f.risks.total) return { ...base, state: "missing", detail: "No risks recorded" };
      return f.risks.approved >= r.minApproved
        ? { ...base, state: "satisfied", detail: `${f.risks.approved} of ${f.risks.total} risks approved` }
        : { ...base, state: "partial", detail: `${f.risks.total} risks recorded, none approved` };
    case "technical_file":
      if (!f.technicalFile.exists) return { ...base, state: "missing", detail: "No technical file started" };
      if (r.state === "approved" && !f.technicalFile.approved) return { ...base, state: "partial", detail: `Version ${f.technicalFile.version ?? 0} not approved` };
      return { ...base, state: "satisfied", detail: `Version ${f.technicalFile.version} approved` };
    case "document": {
      const ev = f.documents.filter((d) => r.kinds.includes(String(d.normalized.kind)));
      return ev.length
        ? { ...base, state: "satisfied", evidence: pick(ev), freshestAt: freshest(ev), detail: `${ev.length} document(s)` }
        : { ...base, state: "missing", detail: `Attach a document of type: ${r.kinds.join(", ").replace(/_/g, " ")}` };
    }
    case "scope_assessment":
      return f.scopeAssessment
        ? { ...base, state: "satisfied", freshestAt: f.scopeAssessment.createdAt, detail: `Latest outcome: ${f.scopeAssessment.outcome.replace(/_/g, " ").toLowerCase()}` }
        : { ...base, state: "missing", detail: "No scope assessment recorded" };
    case "incident_readiness": {
      const contact = !!f.product.securityContact?.trim();
      if (!contact) return { ...base, state: "missing", detail: "No security contact recorded" };
      return f.incidents.ownerAssigned || f.incidents.total === 0
        ? { ...base, state: "satisfied", detail: f.incidents.total ? `${f.incidents.open} open case(s) with owners` : "Contact recorded; no incident cases yet" }
        : { ...base, state: "partial", detail: "Open incident cases without an owner" };
    }
    case "manual":
      return { ...base, state: "manual", detail: "Link supporting evidence on the requirement" };
  }
}

/** Suggested workflow status for a requirement from its controls and linked evidence. */
export function suggestStatus(results: ControlResult[], linkedEvidence: number): "EVIDENCE_AVAILABLE" | "IN_PROGRESS" | "NOT_ASSESSED" {
  const auto = results.filter((r) => r.state !== "manual");
  if (auto.length && auto.every((r) => r.state === "satisfied")) return "EVIDENCE_AVAILABLE";
  if (!auto.length && linkedEvidence > 0) return "EVIDENCE_AVAILABLE";
  if (results.some((r) => r.state === "satisfied" || r.state === "partial") || linkedEvidence > 0) return "IN_PROGRESS";
  return "NOT_ASSESSED";
}
