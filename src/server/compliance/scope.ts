// CRA scope assistant: inspectable rules, not a legal determination. Every finding cites
// the provision it is based on (docs/CRA-SOURCES.md §1–2, §7) and says what must be
// confirmed by a qualified person.
export const SCOPE_RULES_VERSION = "cra-scope-2026-10-01";

const ELI = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng";
type Answer = "yes" | "no" | "unsure";

export interface ScopeQuestion {
  id: string;
  text: string;
  help: string;
  reference: string;
}

export const SCOPE_QUESTIONS: ScopeQuestion[] = [
  { id: "digital", text: "Is the product software or hardware (or a component) whose intended or reasonably foreseeable use includes a data connection to a device or network?", help: "Includes software sold separately and products that only connect locally (e.g. USB, Bluetooth).", reference: "Art 2(1); Art 3(1)" },
  { id: "market", text: "Is it made available on the EU market?", help: "Supplied for distribution or use on the EU market, including downloads offered to EU users.", reference: "Art 2(1); Art 3(22)" },
  { id: "commercial", text: "Is it supplied in the course of a commercial activity (paid, monetised or as part of a business)?", help: "Free products can still be commercial. Non-monetised open source developed outside commercial activity is treated differently.", reference: "Art 3(13); recitals 15–19" },
  { id: "saas_only", text: "Is the offering exclusively a hosted service (SaaS) with no software or device distributed to users?", help: "Remote data processing is covered only where it is necessary for a product with digital elements to perform its functions.", reference: "Art 3(2); recitals 11–12" },
  { id: "sector_excluded", text: "Is it covered by Regulation (EU) 2017/745 (medical devices), 2017/746 (IVD), 2019/2144 (vehicles), certified under 2018/1139 (aviation), or marine equipment under Directive 2014/90/EU?", help: "These products are excluded from the CRA or handled by sectoral rules.", reference: "Art 2(2)–(4)" },
  { id: "defence", text: "Was it developed or modified exclusively for national security or defence, or to process classified information?", help: "", reference: "Art 2(7)" },
  { id: "placed_before_2027", text: "Was (or will) this version be placed on the market before 11 December 2027 without later substantial modification?", help: "Most obligations then apply only after substantial modification, but Article 14 reporting still applies.", reference: "Art 69(2)–(3)" },
];

export const IMPORTANT_CATEGORIES: { id: string; label: string; cls: "I" | "II" | "critical" }[] = [
  ...["Identity management / privileged access management", "Standalone or embedded browser", "Password manager", "Anti-malware software", "VPN product", "Network management system", "SIEM", "Boot manager", "PKI / certificate issuance software", "Physical or virtual network interface", "Operating system", "Router, modem or switch", "Microprocessor with security functions", "Microcontroller with security functions", "ASIC / FPGA with security functions", "Smart-home general-purpose virtual assistant", "Smart-home security product (lock, camera, alarm…)", "Connected toy with social interaction or location tracking", "Personal wearable with health monitoring or for children"].map((label, i) => ({ id: `I-${i + 1}`, label, cls: "I" as const })),
  ...["Hypervisor or container runtime", "Firewall / intrusion detection or prevention", "Tamper-resistant microprocessor", "Tamper-resistant microcontroller"].map((label, i) => ({ id: `II-${i + 1}`, label, cls: "II" as const })),
  ...["Hardware device with security box", "Smart meter gateway / advanced security device", "Smartcard or secure element"].map((label, i) => ({ id: `C-${i + 1}`, label, cls: "critical" as const })),
];

export type ScopeOutcome = "LIKELY_RELEVANT" | "POTENTIALLY_RELEVANT" | "UNCLEAR" | "MANUAL_REVIEW_REQUIRED" | "LIKELY_NOT_RELEVANT";

export interface ScopeFinding {
  topic: string;
  conclusion: string;
  reasoning: string;
  references: { label: string; url: string }[];
  confirm: boolean;
}

export interface ScopeAnswers {
  answers: Record<string, Answer>;
  categories: string[];
}

const ref = (label: string) => ({ label, url: ELI });

export function evaluateScope(input: ScopeAnswers): { outcome: ScopeOutcome; findings: ScopeFinding[] } {
  const a = (id: string): Answer => input.answers[id] ?? "unsure";
  const findings: ScopeFinding[] = [];
  let outcome: ScopeOutcome;

  if (a("sector_excluded") === "yes" || a("defence") === "yes") {
    outcome = "MANUAL_REVIEW_REQUIRED";
    findings.push({
      topic: "Exclusions",
      conclusion: "An exclusion may apply.",
      reasoning: "You indicated sectoral legislation or a national-security/defence purpose that the CRA excludes or defers to. Confirm the exact legal basis and that it covers this product version.",
      references: [ref("Art 2(2)–(4)"), ref("Art 2(7)")],
      confirm: true,
    });
  } else if (a("digital") === "no" || a("market") === "no") {
    outcome = "LIKELY_NOT_RELEVANT";
    findings.push({
      topic: "Product with digital elements on the EU market",
      conclusion: "The CRA likely does not apply on these answers.",
      reasoning: "The CRA applies to products with digital elements with a data connection that are made available on the EU market. You answered that one of these conditions is not met. Re-assess if the product or its distribution changes.",
      references: [ref("Art 2(1)"), ref("Art 3(1)")],
      confirm: true,
    });
  } else if (a("saas_only") === "yes") {
    outcome = "POTENTIALLY_RELEVANT";
    findings.push({
      topic: "Hosted service",
      conclusion: "A pure hosted service is generally addressed by NIS2 rather than the CRA, unless it is remote data processing for a product.",
      reasoning: "Remote data processing is in scope only where software is designed under the manufacturer's responsibility and the product cannot perform a function without it. Check whether any client, agent, app or device you distribute depends on this service.",
      references: [ref("Art 3(2)"), ref("Recitals 11–12")],
      confirm: true,
    });
  } else if (a("commercial") === "no") {
    outcome = "MANUAL_REVIEW_REQUIRED";
    findings.push({
      topic: "Commercial activity",
      conclusion: "Non-commercial supply changes how the CRA applies.",
      reasoning: "Free and open-source software supplied outside a commercial activity is not in scope as such; open-source software stewards have specific obligations. Determine whether your supply is commercial.",
      references: [ref("Art 3(13)"), ref("Art 24"), ref("Recitals 15–19")],
      confirm: true,
    });
  } else if (["digital", "market", "commercial", "saas_only", "sector_excluded", "defence"].some((q) => a(q) === "unsure")) {
    outcome = "UNCLEAR";
    findings.push({
      topic: "Open questions",
      conclusion: "Some scope questions are unanswered.",
      reasoning: "Answer the questions marked unsure; the result cannot be narrowed until then.",
      references: [ref("Art 2"), ref("Art 3")],
      confirm: true,
    });
  } else {
    outcome = "LIKELY_RELEVANT";
    findings.push({
      topic: "Scope",
      conclusion: "The CRA is likely relevant to this product.",
      reasoning: "On your answers the product is a product with digital elements with a data connection, made available on the EU market in the course of a commercial activity, with no exclusion indicated.",
      references: [ref("Art 2(1)"), ref("Art 3(1)")],
      confirm: true,
    });
  }

  if (a("placed_before_2027") === "yes" && outcome !== "LIKELY_NOT_RELEVANT")
    findings.push({
      topic: "Products placed before 11 December 2027",
      conclusion: "Article 14 reporting applies even before general application.",
      reasoning: "Products placed on the market before 11 December 2027 are subject to the CRA only after substantial modification, but the reporting obligations of Article 14 apply to them from 11 September 2026.",
      references: [ref("Art 69(2)"), ref("Art 69(3)"), ref("Art 71(2)")],
      confirm: false,
    });

  const cats = IMPORTANT_CATEGORIES.filter((c) => input.categories.includes(c.id));
  if (cats.length && outcome !== "LIKELY_NOT_RELEVANT") {
    const worst = cats.some((c) => c.cls === "critical") ? "critical (Annex IV)" : cats.some((c) => c.cls === "II") ? "important class II (Annex III)" : "important class I (Annex III)";
    findings.push({
      topic: "Classification",
      conclusion: `Core functionality may match a category listed as ${worst}.`,
      reasoning: `You selected: ${cats.map((c) => c.label).join("; ")}. Classification depends on the product's core functionality and the technical descriptions in Implementing Regulation (EU) 2025/2392; integrating such a component does not by itself change the host product's class. Classification determines the conformity assessment procedure.`,
      references: [ref("Art 7"), ref("Art 8"), ref("Annex III"), ref("Annex IV"), ref("Art 32"), { label: "Implementing Regulation (EU) 2025/2392", url: "https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng" }],
      confirm: true,
    });
    if (outcome === "LIKELY_RELEVANT") outcome = "MANUAL_REVIEW_REQUIRED";
  } else if (outcome === "LIKELY_RELEVANT") {
    findings.push({
      topic: "Classification",
      conclusion: "No Annex III/IV category selected: default category (internal control, module A, may be available).",
      reasoning: "If the product's core functionality matches none of the Annex III/IV categories, the manufacturer may use internal control. Verify against Implementing Regulation (EU) 2025/2392.",
      references: [ref("Art 32(1)(a)"), ref("Annex VIII Part I")],
      confirm: true,
    });
  }
  return { outcome, findings };
}
