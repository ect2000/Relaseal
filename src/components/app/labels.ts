export const TYPE_LABEL: Record<string, string> = {
  software: "Software",
  desktop: "Desktop application",
  self_hosted: "Self-hosted / on-premise",
  sdk: "SDK / library",
  mobile: "Mobile app",
  firmware: "Firmware / embedded",
  connected_device: "Connected device",
  other: "Other",
};

export const JUSTIFICATION_LABEL: [string, string][] = [
  ["component_not_present", "Component not present"],
  ["vulnerable_code_not_present", "Vulnerable code not present"],
  ["vulnerable_code_not_in_execute_path", "Vulnerable code not in execute path"],
  ["vulnerable_code_cannot_be_controlled_by_adversary", "Vulnerable code cannot be controlled by adversary"],
  ["inline_mitigations_already_exist", "Inline mitigations already exist"],
];

export const EVIDENCE_TYPE_LABEL: Record<string, string> = {
  SOURCE_SNAPSHOT: "Source",
  RELEASE_METADATA: "Release",
  CI_RUN: "CI run",
  ARTIFACT: "Artifact",
  CHECK_RUN: "Check",
  SBOM: "SBOM",
  VULNERABILITY_SCAN: "Vuln. snapshot",
  VULNERABILITY_DECISION: "VEX decision",
  RISK_REVIEW: "Risk review",
  APPROVAL: "Approval",
  DOCUMENT: "Document",
  NOTE: "Note",
};
