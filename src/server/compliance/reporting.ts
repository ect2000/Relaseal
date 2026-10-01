// Article 14 reporting stages, deadlines and required contents, with source metadata.
// Relaseal prepares drafts; submission happens by a human in ENISA's Single Reporting
// Platform (no official API exists at initial release — docs/CRA-SOURCES.md §11).
export type IncidentKind = "actively_exploited_vulnerability" | "severe_incident" | "vulnerability_case";
export type Stage = "early_warning" | "notification" | "final_report" | "intermediate" | "user_notice";

export const SRP_PORTAL = "https://portal.cra-srp.enisa.europa.eu/";
const ELI = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng";

export interface StageDef {
  stage: Stage;
  title: string;
  reference: string;
  deadline: string;
  fields: { key: string; label: string; required: boolean }[];
}

const common = {
  sensitivity: { key: "sensitivity", label: "Sensitivity of the information (where applicable)", required: false },
  memberStates: { key: "member_states", label: "Member States where the product was made available (where applicable)", required: false },
  title: { key: "title", label: "Title (SRP)", required: true },
};

export const STAGES: Record<Exclude<IncidentKind, "vulnerability_case">, StageDef[]> = {
  actively_exploited_vulnerability: [
    {
      stage: "early_warning",
      title: "Early warning",
      reference: "Art 14(2)(a)",
      deadline: "24 hours after awareness",
      fields: [
        common.title,
        { key: "summary", label: "Summary of the actively exploited vulnerability", required: true },
        common.memberStates,
        { key: "cve_id", label: "CVE ID (where available)", required: false },
        { key: "euvd_id", label: "EUVD ID (where available)", required: false },
        { key: "component", label: "Affected component (where known)", required: false },
        { key: "attack_vector", label: "Attack vector (where known)", required: false },
      ],
    },
    {
      stage: "notification",
      title: "Vulnerability notification",
      reference: "Art 14(2)(b)",
      deadline: "72 hours after awareness",
      fields: [
        { key: "product", label: "Product concerned", required: true },
        { key: "nature", label: "General nature of the exploit and of the vulnerability", required: true },
        { key: "measures_taken", label: "Corrective or mitigating measures taken", required: true },
        { key: "user_measures", label: "Corrective or mitigating measures users can take", required: true },
        common.sensitivity,
        { key: "pec_reasons", label: "Particular Exceptional Circumstances — reasons (only if you invoke PEC, Art 14(2)(b) last subparagraph)", required: false },
      ],
    },
    {
      stage: "final_report",
      title: "Final report",
      reference: "Art 14(2)(c)",
      deadline: "14 days after a corrective or mitigating measure is available",
      fields: [
        { key: "description", label: "Description of the vulnerability, including severity and impact", required: true },
        { key: "malicious_actor", label: "Information on any malicious actor exploiting it (where available)", required: false },
        { key: "update", label: "Details of the security update or other corrective measures made available", required: true },
      ],
    },
  ],
  severe_incident: [
    {
      stage: "early_warning",
      title: "Early warning",
      reference: "Art 14(4)(a)",
      deadline: "24 hours after awareness",
      fields: [
        common.title,
        { key: "summary", label: "Summary of the severe incident", required: true },
        { key: "malicious_suspected", label: "Whether the incident is suspected of being caused by unlawful or malicious acts", required: true },
        common.memberStates,
      ],
    },
    {
      stage: "notification",
      title: "Incident notification",
      reference: "Art 14(4)(b)",
      deadline: "72 hours after awareness",
      fields: [
        { key: "nature", label: "Nature of the incident", required: true },
        { key: "initial_assessment", label: "Initial assessment of the incident", required: true },
        { key: "measures_taken", label: "Corrective or mitigating measures taken", required: true },
        { key: "user_measures", label: "Corrective or mitigating measures users can take", required: true },
        common.sensitivity,
      ],
    },
    {
      stage: "final_report",
      title: "Final report",
      reference: "Art 14(4)(c)",
      deadline: "One month after submission of the incident notification",
      fields: [
        { key: "description", label: "Detailed description, including severity and impact", required: true },
        { key: "root_cause", label: "Type of threat or root cause likely to have triggered the incident", required: true },
        { key: "mitigations", label: "Applied and ongoing mitigation measures", required: true },
      ],
    },
  ],
};

export const USER_NOTICE: StageDef = {
  stage: "user_notice",
  title: "Information to impacted users",
  reference: "Art 14(8)",
  deadline: "After becoming aware (no fixed period)",
  fields: [
    { key: "description", label: "The vulnerability or incident", required: true },
    { key: "mitigations", label: "Risk mitigation and corrective measures users can deploy", required: true },
  ],
};

export interface Deadline {
  stage: Stage;
  title: string;
  reference: string;
  due: Date | null;
  basis: string;
  sourceUrl: string;
}

const H = 3_600_000;

export function deadlines(i: {
  kind: IncidentKind;
  awareAt: Date;
  correctiveMeasureAt: Date | null;
  notificationSubmittedAt: Date | null;
}): Deadline[] {
  if (i.kind === "vulnerability_case") return [];
  const out: Deadline[] = [
    { stage: "early_warning", title: "Early warning", reference: i.kind === "severe_incident" ? "Art 14(4)(a)" : "Art 14(2)(a)", due: new Date(i.awareAt.getTime() + 24 * H), basis: "24 h after awareness", sourceUrl: ELI },
    { stage: "notification", title: i.kind === "severe_incident" ? "Incident notification" : "Vulnerability notification", reference: i.kind === "severe_incident" ? "Art 14(4)(b)" : "Art 14(2)(b)", due: new Date(i.awareAt.getTime() + 72 * H), basis: "72 h after awareness", sourceUrl: ELI },
  ];
  if (i.kind === "actively_exploited_vulnerability")
    out.push({
      stage: "final_report",
      title: "Final report",
      reference: "Art 14(2)(c)",
      due: i.correctiveMeasureAt ? new Date(i.correctiveMeasureAt.getTime() + 14 * 24 * H) : null,
      basis: i.correctiveMeasureAt ? "14 days after the corrective measure became available" : "Starts when a corrective or mitigating measure is available",
      sourceUrl: ELI,
    });
  else {
    let due: Date | null = null;
    if (i.notificationSubmittedAt) {
      due = new Date(i.notificationSubmittedAt);
      due.setUTCMonth(due.getUTCMonth() + 1);
    }
    out.push({
      stage: "final_report",
      title: "Final report",
      reference: "Art 14(4)(c)",
      due,
      basis: due ? "One month after the incident notification was submitted" : "Starts when the incident notification is submitted",
      sourceUrl: ELI,
    });
  }
  return out;
}
