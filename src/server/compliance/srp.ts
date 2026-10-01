// Maps an Article 14 report draft to the fields of ENISA's CRA Single Reporting Platform
// (SRP), in the order the SRP form asks for them. The SRP has no API and accepts English
// only (SRP AR User Manual v1.1, Sept 2026); a person copies these values into the portal
// and records the submission in Relaseal.
import type { IncidentKind, Stage } from "./reporting";

export interface SrpField {
  label: string;
  value: string;
  required: boolean;
  /** Where the value comes from, shown to the person filling the portal. */
  source: string;
}

export interface SrpInput {
  kind: Exclude<IncidentKind, "vulnerability_case">;
  stage: Stage;
  incident: { reference: string; title: string; awareAt: Date; correctiveMeasureAt: Date | null; vulnerabilityId: string | null };
  manufacturer: { name: string; address: string | null };
  products: { name: string; version: string }[];
  content: Record<string, string>;
  /** Digest of the draft revision the values come from (for the Additional notes field). */
  draft: { revision: number; digest: string } | null;
}

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

export function srpSheet(i: SrpInput): SrpField[] {
  const c = (k: string) => (i.content[k] ?? "").trim();
  const draft = i.draft ? `draft revision ${i.draft.revision}` : "case data";
  const productLine = i.products.length ? [...new Set(i.products.map((p) => `${p.name} ${p.version}`))].join("; ") : "";
  const aev = i.kind === "actively_exploited_vulnerability";
  const notes = `Relaseal case ${i.incident.reference}${i.draft ? `; ${draft}, ${i.draft.digest}` : ""}.`;
  const cve = c("cve_id") || (i.incident.vulnerabilityId?.startsWith("CVE-") ? i.incident.vulnerabilityId : "");
  const f = (label: string, value: string, required: boolean, source: string): SrpField => ({ label, value, required, source });

  switch (i.stage) {
    case "early_warning":
      return [
        f("Notification type", aev ? "Actively Exploited Vulnerability" : "Severe Incident", true, "case type"),
        f("Title", c("title") || i.incident.title, true, draft),
        f("Summary", c("summary"), true, draft),
        f("Manufacturer", i.manufacturer.name, true, "product profile"),
        f("Product name and version", productLine, true, "affected releases"),
        f("Member States where the product is available", c("member_states"), false, draft),
        f("Date and time of awareness (UTC)", iso(i.incident.awareAt), true, "case"),
        ...(aev
          ? [
              f("CVE ID", cve, false, cve === c("cve_id") ? draft : "case"),
              f("EUVD ID", c("euvd_id"), false, draft),
              f("Affected component", c("component"), false, draft),
              f("Attack vector", c("attack_vector"), false, draft),
            ]
          : [f("Suspected unlawful or malicious act", c("malicious_suspected"), true, draft)]),
        f("Additional notes", notes, false, "Relaseal"),
      ];
    case "notification":
      return [
        f(aev ? "General nature of the exploit and of the vulnerability" : "Nature of the incident", c("nature"), true, draft),
        ...(aev ? [] : [f("Initial assessment", c("initial_assessment"), true, draft)]),
        f("Product concerned", c("product") || productLine, aev, c("product") ? draft : "affected releases"),
        f("Corrective or mitigating measures taken", c("measures_taken"), true, draft),
        f("Corrective or mitigating measures users can take", c("user_measures"), true, draft),
        f("Sensitivity of the information", c("sensitivity"), false, draft),
        ...(aev ? [f("Particular Exceptional Circumstances (PEC) — reasons, only if invoked", c("pec_reasons"), false, draft)] : []),
        f("Additional notes", notes, false, "Relaseal"),
      ];
    case "final_report":
      return aev
        ? [
            f("Description of the vulnerability, including severity and impact", c("description"), true, draft),
            f("Malicious actor exploiting the vulnerability (where available)", c("malicious_actor"), false, draft),
            f("Security update or other corrective measures made available", c("update"), true, draft),
            f("Date the corrective or mitigating measure became available", i.incident.correctiveMeasureAt ? iso(i.incident.correctiveMeasureAt) : "", true, "case timeline"),
            f("Additional notes", notes, false, "Relaseal"),
          ]
        : [
            f("Detailed description, including severity and impact", c("description"), true, draft),
            f("Type of threat or root cause", c("root_cause"), true, draft),
            f("Applied and ongoing mitigation measures", c("mitigations"), true, draft),
            f("Additional notes", notes, false, "Relaseal"),
          ];
    default:
      return [];
  }
}

/** Required SRP fields that are still empty (the portal would reject the submission). */
export function missingRequired(sheet: SrpField[]) {
  return sheet.filter((s) => s.required && !s.value.trim()).map((s) => s.label);
}

const SPANISH = /\b(el|la|los|las|del|que|para|con|una|por|está|están|vulnerabilidad|producto|usuarios|medidas|actualización|también|según|incidente)\b/gi;
const ENGLISH = /\b(the|and|of|to|is|are|with|for|vulnerability|product|users|measures|update|incident|affected)\b/gi;

/** Heuristic: the text is probably not English (the SRP only accepts English). */
export function looksNonEnglish(text: string): boolean {
  const t = text.trim();
  if (t.length < 40) return false;
  const es = (t.match(SPANISH) ?? []).length;
  const en = (t.match(ENGLISH) ?? []).length;
  return es >= 3 && es > en;
}
