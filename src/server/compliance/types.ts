// Framework-generic compliance model. CRA is one FrameworkDef; adding a framework means
// adding requirements and linking them to existing controls — the evidence graph and
// controls are reused unchanged.

export interface FrameworkDef {
  id: string;
  name: string;
  version: string;
  officialTitle: string;
  officialUrl: string;
  sourceConsulted: string;
}

export interface RequirementDef {
  id: string;
  frameworkId: string;
  reference: string;
  title: string;
  description: string;
  category: string;
  officialUrl: string;
  appliesFrom: string;
  sort: number;
}

/** Deterministic rule evaluated against a product's evidence graph. */
export type EvidenceRule =
  | { kind: "latest_release_evidence"; evidenceType: string; filter?: { field: string; equals: string } }
  | { kind: "latest_release_item"; item: string }
  | { kind: "supported_releases_evidence"; evidenceType: string }
  | { kind: "product_field"; field: "securityContact" | "cvdPolicyUrl" | "intendedPurpose" | "manufacturerName" }
  | { kind: "support_policy"; require: ("defined" | "rationale" | "end_date_published" | "min_five_years_or_rationale")[] }
  | { kind: "risk_register"; minApproved: number }
  | { kind: "technical_file"; state: "exists" | "approved" }
  | { kind: "document"; kinds: string[] }
  | { kind: "scope_assessment" }
  | { kind: "incident_readiness" }
  | { kind: "manual" };

export interface ControlDef {
  id: string;
  title: string;
  description: string;
  rule: EvidenceRule;
  /** Evidence older than this is "stale" (partial). */
  freshnessDays?: number;
  requirements: string[];
}

export type ControlState = "satisfied" | "partial" | "missing" | "manual";

export interface ControlResult {
  controlId: string;
  state: ControlState;
  detail: string;
  evidence: { id: string; title: string; type: string; capturedAt: Date; releaseVersion: string | null }[];
  freshestAt: Date | null;
}

export const MAPPING_STATUSES = ["NOT_ASSESSED", "IN_PROGRESS", "EVIDENCE_AVAILABLE", "REVIEW_REQUIRED", "NOT_APPLICABLE_WITH_REASON"] as const;
export type MappingStatus = (typeof MAPPING_STATUSES)[number];

export const MAPPING_STATUS_LABEL: Record<MappingStatus, string> = {
  NOT_ASSESSED: "Not assessed",
  IN_PROGRESS: "In progress",
  EVIDENCE_AVAILABLE: "Evidence available",
  REVIEW_REQUIRED: "Review required",
  NOT_APPLICABLE_WITH_REASON: "Not applicable (with reason)",
};
