import type { OccurrenceStatus } from "../db/schema";
import { needsReview } from "./vex";

export const EVIDENCE_REQUIREMENTS = [
  { key: "source", label: "Source snapshot", help: "Git tag and the full 40-character commit SHA it points to." },
  { key: "build", label: "Build", help: "At least one successful CI run for the release commit." },
  { key: "artifact_hash", label: "Artifact hash", help: "At least one release artifact with a SHA-256 digest." },
  { key: "sbom", label: "SBOM", help: "At least one CycloneDX or SPDX SBOM parsed without errors." },
  { key: "vulnerability_snapshot", label: "Vulnerability snapshot", help: "A completed vulnerability scan of the latest parsed SBOM." },
  { key: "vulnerability_review", label: "Vulnerability review", help: "Every finding has a final decision: affected, not affected, fixed or accepted risk." },
  { key: "security_tests", label: "Security tests", help: "At least one passing security check run, or attached security-test evidence." },
  { key: "risk_review", label: "Risk review", help: "A recorded release risk review whose outcome is not 'not acceptable'." },
  { key: "approval", label: "Approval", help: "A release approval bound to the current passport digest." },
  { key: "provenance", label: "Signed provenance", help: "A Sigstore signature or SLSA provenance verified by Relaseal that matches the release commit or one of its artifacts." },
] as const;

export type RequirementKey = (typeof EVIDENCE_REQUIREMENTS)[number]["key"];
export const REQUIREMENT_KEYS = EVIDENCE_REQUIREMENTS.map((r) => r.key) as RequirementKey[];
/** Required by default for new products; "provenance" is opt-in. */
export const DEFAULT_REQUIREMENT_KEYS = REQUIREMENT_KEYS.filter((k) => k !== "provenance");
export type ItemState = "complete" | "missing" | "attention";

export interface ReleaseFacts {
  tagName: string | null;
  commitSha: string | null;
  builds: { conclusion: string | null }[];
  artifactsWithSha256: number;
  sboms: { id: string; status: string; createdAt: Date }[];
  latestScan: { sbomId: string; status: string } | null;
  occurrences: { status: OccurrenceStatus }[];
  securityChecks: { conclusion: string | null }[];
  securityTestDocuments: number;
  latestRiskReview: { outcome: string } | null;
  latestApproval: { decision: string; passportDigest: string } | null;
  currentDigest: string;
  /** Verified attestations: total, matching the release (commit or artifact), contradicting it. */
  provenance?: { verified: number; matching: number; mismatching: number };
}

export interface CompletenessItem {
  key: RequirementKey;
  label: string;
  help: string;
  state: ItemState;
  detail: string;
}

export interface Completeness {
  items: CompletenessItem[];
  required: number;
  complete: number;
  /** floor(complete / required × 100). Only "complete" items count; "attention" does not. */
  percent: number;
}

function evaluate(key: RequirementKey, f: ReleaseFacts): { state: ItemState; detail: string } {
  switch (key) {
    case "source":
      if (f.tagName && f.commitSha) return { state: "complete", detail: `${f.tagName} → ${f.commitSha.slice(0, 12)}` };
      return { state: "missing", detail: f.tagName ? "Commit SHA not resolved" : "No tag recorded" };
    case "build": {
      const ok = f.builds.filter((b) => b.conclusion === "success").length;
      if (ok) return { state: "complete", detail: `${ok} successful run${ok > 1 ? "s" : ""}` };
      if (f.builds.length) return { state: "attention", detail: `${f.builds.length} run(s), none successful` };
      return { state: "missing", detail: "No CI run linked to the release commit" };
    }
    case "artifact_hash":
      return f.artifactsWithSha256
        ? { state: "complete", detail: `${f.artifactsWithSha256} artifact(s) hashed` }
        : { state: "missing", detail: "No artifact with a SHA-256 digest" };
    case "sbom": {
      const parsed = f.sboms.filter((s) => s.status === "parsed").length;
      if (parsed) return { state: "complete", detail: `${parsed} SBOM(s) parsed` };
      if (f.sboms.some((s) => s.status === "failed")) return { state: "attention", detail: "SBOM import failed" };
      if (f.sboms.length) return { state: "attention", detail: "SBOM is being processed" };
      return { state: "missing", detail: "No SBOM attached" };
    }
    case "vulnerability_snapshot": {
      const latest = f.sboms
        .filter((s) => s.status === "parsed")
        .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime())[0];
      if (!latest) return { state: "missing", detail: "Requires a parsed SBOM" };
      if (!f.latestScan) return { state: "missing", detail: "No scan yet" };
      if (f.latestScan.status === "failed") return { state: "attention", detail: "Latest scan failed" };
      if (f.latestScan.status !== "completed") return { state: "attention", detail: "Scan in progress" };
      if (f.latestScan.sbomId !== latest.id) return { state: "attention", detail: "Scan predates the latest SBOM" };
      return { state: "complete", detail: "Latest SBOM scanned" };
    }
    case "vulnerability_review": {
      if (!f.latestScan || f.latestScan.status !== "completed") return { state: "missing", detail: "Requires a completed scan" };
      if (!f.occurrences.length) return { state: "complete", detail: "No known vulnerabilities at scan time" };
      const pending = f.occurrences.filter((o) => needsReview(o.status)).length;
      if (pending) return { state: "attention", detail: `${pending} of ${f.occurrences.length} finding(s) need a decision` };
      return { state: "complete", detail: `${f.occurrences.length} finding(s) decided` };
    }
    case "security_tests": {
      const passed = f.securityChecks.filter((c) => c.conclusion === "success").length;
      if (passed || f.securityTestDocuments)
        return { state: "complete", detail: `${passed} passing security check(s), ${f.securityTestDocuments} document(s)` };
      if (f.securityChecks.length) return { state: "attention", detail: "Security checks present but not passing" };
      return { state: "missing", detail: "No security checks found" };
    }
    case "risk_review":
      if (!f.latestRiskReview) return { state: "missing", detail: "No risk review recorded" };
      if (f.latestRiskReview.outcome === "not_acceptable") return { state: "attention", detail: "Latest review: not acceptable" };
      return { state: "complete", detail: `Outcome: ${f.latestRiskReview.outcome.replace(/_/g, " ")}` };
    case "provenance": {
      const p = f.provenance ?? { verified: 0, matching: 0, mismatching: 0 };
      if (p.mismatching) return { state: "attention", detail: `${p.mismatching} verified attestation(s) point to a different commit` };
      if (p.matching) return { state: "complete", detail: `${p.matching} verified attestation(s) match this release` };
      if (p.verified) return { state: "attention", detail: "Verified attestations do not reference this release's commit or artifacts" };
      return { state: "missing", detail: "No verified signature or provenance" };
    }
    case "approval":
      if (!f.latestApproval || f.latestApproval.decision !== "approved") return { state: "missing", detail: "Not approved" };
      if (f.latestApproval.passportDigest !== f.currentDigest)
        return { state: "attention", detail: "Evidence changed after approval; re-approval required" };
      return { state: "complete", detail: "Approved at current digest" };
  }
}

export function computeCompleteness(required: readonly string[], facts: ReleaseFacts): Completeness {
  const items = EVIDENCE_REQUIREMENTS.filter((r) => required.includes(r.key)).map((r) => ({
    key: r.key,
    label: r.label,
    help: r.help,
    ...evaluate(r.key, facts),
  }));
  const complete = items.filter((i) => i.state === "complete").length;
  return {
    items,
    required: items.length,
    complete,
    percent: items.length ? Math.floor((complete / items.length) * 100) : 0,
  };
}
