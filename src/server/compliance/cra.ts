// CRA (Regulation (EU) 2024/2847) as framework data. Every row is traceable to
// docs/CRA-SOURCES.md (official text consulted 2026-10-01). Titles and descriptions
// are paraphrases, not legal text. Statuses produced from this catalogue describe
// workflow and evidence, never legal compliance.
import type { FrameworkDef, RequirementDef } from "./types";

const ELI = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng";
const GENERAL = "2027-12-11";
const ART14 = "2026-09-11";

export const CRA: FrameworkDef = {
  id: "cra-2024-2847",
  name: "EU Cyber Resilience Act",
  version: "Regulation (EU) 2024/2847",
  officialTitle:
    "Regulation (EU) 2024/2847 of the European Parliament and of the Council of 23 October 2024 on horizontal cybersecurity requirements for products with digital elements",
  officialUrl: ELI,
  sourceConsulted: "2026-10-01",
};

type Row = [id: string, reference: string, title: string, description: string, category: string, appliesFrom?: string];

const rows: Row[] = [
  // Manufacturer obligations (Art 13)
  ["CRA-ART13-RA", "Art 13(2)-(3)", "Cybersecurity risk assessment", "Assess cybersecurity risks, apply the outcome across the lifecycle, and document and update the assessment during the support period.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-RA-TD", "Art 13(4)", "Risk assessment in technical documentation", "Include the risk assessment in technical documentation and justify any non-applicable essential requirement.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-DD", "Art 13(5)", "Third-party component due diligence", "Exercise due diligence so integrated third-party components, including free and open-source software, do not compromise security.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-UPSTREAM", "Art 13(6)", "Report component vulnerabilities upstream", "Report vulnerabilities found in integrated components to their maintainer and share fixes where appropriate.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-DOC", "Art 13(7)", "Document cybersecurity aspects", "Systematically document relevant cybersecurity aspects, including known vulnerabilities and third-party information.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-SP", "Art 13(8)", "Determine support period", "Set a support period reflecting expected use time — at least five years unless expected use is shorter — and record the basis.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-SBOM", "Art 13(24); Annex I Part II(1)", "SBOM drawn up", "Maintain a machine-readable SBOM covering at least top-level dependencies; the Commission may specify its format.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-UPD-AVAIL", "Art 13(9)", "Security updates remain available", "Keep each security update available for 10 years after issue or the remainder of the support period, whichever is longer.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-RETAIN", "Art 13(13)", "Retain documentation and EU DoC", "Keep technical documentation and the EU declaration of conformity for 10 years after placing on the market or the support period, whichever is longer.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-SPOC", "Art 13(17)", "Single point of contact", "Designate an easily identifiable single point of contact for users, including for vulnerability reporting.", "Manufacturer obligations (Art 13)"],
  ["CRA-ART13-EOS", "Art 13(19)", "Support end date disclosed", "State the end date of the support period (at least month and year) clearly at the time of purchase.", "Manufacturer obligations (Art 13)"],
  // Annex I Part I
  ["CRA-AI-P1-1", "Annex I Part I(1)", "Risk-appropriate cybersecurity level", "Design, develop and produce the product to ensure cybersecurity appropriate to the risks.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2A", "Annex I Part I(2)(a)", "No known exploitable vulnerabilities", "Make the product available on the market without known exploitable vulnerabilities.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2B", "Annex I Part I(2)(b)", "Secure by default configuration", "Ship with a secure-by-default configuration and the possibility to reset to the original state.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2C", "Annex I Part I(2)(c)", "Security updates supported", "Allow vulnerabilities to be addressed through updates, automatic by default where applicable, with opt-out, notification and postponement.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2D", "Annex I Part I(2)(d)", "Protection from unauthorised access", "Ensure protection from unauthorised access by appropriate control mechanisms and report possible unauthorised access.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2E", "Annex I Part I(2)(e)", "Data confidentiality", "Protect the confidentiality of stored, transmitted or otherwise processed data, e.g. by state-of-the-art encryption.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2F", "Annex I Part I(2)(f)", "Data and code integrity", "Protect the integrity of data, commands, programs and configuration, and report corruptions.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2G", "Annex I Part I(2)(g)", "Data minimisation", "Process only data that is adequate, relevant and limited to what is necessary for the intended purpose.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2H", "Annex I Part I(2)(h)", "Availability and DoS resilience", "Protect the availability of essential and basic functions, including after an incident and against denial-of-service attacks.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2I", "Annex I Part I(2)(i)", "Limit impact on other services", "Minimise the negative impact on the availability of services provided by other devices or networks.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2J", "Annex I Part I(2)(j)", "Limit attack surface", "Design to limit attack surfaces, including external interfaces.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2K", "Annex I Part I(2)(k)", "Exploitation mitigation", "Reduce the impact of an incident using appropriate exploitation mitigation mechanisms and techniques.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2L", "Annex I Part I(2)(l)", "Security logging and monitoring", "Record and monitor relevant internal activity, with an opt-out mechanism for the user.", "Annex I Part I — product properties"],
  ["CRA-AI-P1-2M", "Annex I Part I(2)(m)", "Secure data removal and transfer", "Let users securely and easily remove all data and settings permanently, and transfer data securely where applicable.", "Annex I Part I — product properties"],
  // Annex I Part II
  ["CRA-AI-P2-1", "Annex I Part II(1)", "Identify components; SBOM", "Identify and document vulnerabilities and components, including a machine-readable SBOM of at least the top-level dependencies.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-2", "Annex I Part II(2)", "Remediate without delay", "Address and remediate vulnerabilities without delay, separating security updates from functionality updates where technically feasible.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-3", "Annex I Part II(3)", "Regular security testing", "Apply effective and regular tests and reviews of the product's security.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-4", "Annex I Part II(4)", "Disclose fixed vulnerabilities", "Once an update is available, publish information about fixed vulnerabilities: description, affected products, impact, severity and remediation guidance (delay allowed when justified).", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-5", "Annex I Part II(5)", "Coordinated vulnerability disclosure policy", "Put in place and enforce a policy on coordinated vulnerability disclosure.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-6", "Annex I Part II(6)", "Vulnerability reporting contact", "Facilitate the sharing of information about potential vulnerabilities, including a contact address for reporting them.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-7", "Annex I Part II(7)", "Secure update distribution", "Provide mechanisms to securely distribute updates so vulnerabilities are fixed or mitigated in a timely manner, automatically where applicable.", "Annex I Part II — vulnerability handling"],
  ["CRA-AI-P2-8", "Annex I Part II(8)", "Free updates with advisories", "Disseminate security updates without delay and free of charge, accompanied by advisory messages for users.", "Annex I Part II — vulnerability handling"],
  // Article 14
  ["CRA-ART14-EW", "Art 14(2)(a)", "Vulnerability early warning (24 h)", "Early warning of an actively exploited vulnerability within 24 hours of awareness, indicating Member States where the product was made available.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-VN", "Art 14(2)(b)", "Vulnerability notification (72 h)", "Within 72 hours: product concerned, general nature of exploit and vulnerability, corrective measures taken and measures users can take, sensitivity.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-VFR", "Art 14(2)(c)", "Vulnerability final report (14 days)", "No later than 14 days after a corrective or mitigating measure is available: description incl. severity and impact, malicious actor information, details of the update.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-IEW", "Art 14(4)(a)", "Incident early warning (24 h)", "Early warning of a severe incident within 24 hours of awareness, stating whether unlawful or malicious acts are suspected and Member States concerned.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-IN", "Art 14(4)(b)", "Incident notification (72 h)", "Within 72 hours: nature of the incident, initial assessment, corrective measures taken and user measures, sensitivity.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-IFR", "Art 14(4)(c)", "Incident final report (one month)", "Within one month after the incident notification: detailed description incl. severity and impact, threat type or root cause, applied and ongoing mitigations.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-INT", "Art 14(6)", "Intermediate report on request", "Provide status updates if the coordinator CSIRT requests an intermediate report.", "Reporting obligations (Art 14)", ART14],
  ["CRA-ART14-USERS", "Art 14(8)", "Inform impacted users", "Inform impacted users of the vulnerability or incident and mitigations, in a machine-readable format where appropriate.", "Reporting obligations (Art 14)", ART14],
  // Annex II
  ["CRA-AII-1", "Annex II(1)", "Manufacturer identity and contact", "Name, postal address and email or other digital contact of the manufacturer, and website where available.", "User information (Annex II)"],
  ["CRA-AII-2", "Annex II(2)", "Vulnerability contact and CVD policy location", "Single point of contact for vulnerability information and where the CVD policy can be found.", "User information (Annex II)"],
  ["CRA-AII-3", "Annex II(3)", "Product identification", "Name, type and any additional information enabling unique identification of the product.", "User information (Annex II)"],
  ["CRA-AII-4", "Annex II(4)", "Intended purpose and security properties", "Intended purpose, security environment, essential functionalities and security properties.", "User information (Annex II)"],
  ["CRA-AII-5", "Annex II(5)", "Foreseeable risk circumstances", "Known or foreseeable circumstances that may lead to significant cybersecurity risks.", "User information (Annex II)"],
  ["CRA-AII-6", "Annex II(6)", "EU DoC location", "Where applicable, the internet address of the EU declaration of conformity.", "User information (Annex II)"],
  ["CRA-AII-7", "Annex II(7)", "Support type and end date", "Type of technical security support and the end date of the support period.", "User information (Annex II)"],
  ["CRA-AII-8", "Annex II(8)", "Secure use instructions", "Instructions on secure commissioning and use, updates, decommissioning and data removal, turning off automatic updates, and integrator information.", "User information (Annex II)"],
  ["CRA-AII-9", "Annex II(9)", "SBOM access (if offered)", "If the manufacturer makes the SBOM available to users, information on where it can be accessed.", "User information (Annex II)"],
  // Annex VII
  ["CRA-AVII-1", "Annex VII(1)", "General product description", "Intended purpose, software versions affecting compliance, hardware illustrations, and Annex II user information.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-2", "Annex VII(2)", "Design, development, vulnerability handling", "Architecture, vulnerability handling specifications (SBOM, CVD policy, contact, update distribution), production and monitoring processes.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-3", "Annex VII(3)", "Cybersecurity risk assessment", "The Art 13 risk assessment, including how Annex I Part I requirements apply.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-4", "Annex VII(4)", "Support period rationale", "Information taken into account to determine the support period.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-5", "Annex VII(5)", "Standards and solutions applied", "Harmonised standards, common specifications or certification schemes applied, or descriptions of the solutions adopted.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-6", "Annex VII(6)", "Conformity test reports", "Reports of tests verifying conformity of the product and vulnerability handling processes with Annex I.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-7", "Annex VII(7)", "Copy of the EU DoC", "A copy of the EU declaration of conformity.", "Technical documentation (Annex VII)"],
  ["CRA-AVII-8", "Annex VII(8)", "SBOM on authority request", "Where applicable, the SBOM further to a reasoned request from a market surveillance authority.", "Technical documentation (Annex VII)"],
  // Conformity
  ["CRA-ART32-CA", "Art 32", "Conformity assessment procedure", "Carry out the applicable conformity assessment procedure (module A, B+C, H or certification depending on classification).", "Conformity (Arts 28–32)"],
  ["CRA-ART28-DOC", "Art 28; Annex V", "EU declaration of conformity", "Draw up and keep updated the EU declaration of conformity with the contents of Annex V.", "Conformity (Arts 28–32)"],
  ["CRA-ART30-CE", "Art 30", "CE marking", "Affix the CE marking before placing on the market (for software: on the EU DoC or accompanying website).", "Conformity (Arts 28–32)"],
];

export const CRA_REQUIREMENTS: RequirementDef[] = rows.map(([id, reference, title, description, category, appliesFrom], i) => ({
  id,
  frameworkId: CRA.id,
  reference,
  title,
  description,
  category,
  officialUrl: ELI,
  appliesFrom: appliesFrom ?? GENERAL,
  sort: i + 1,
}));
