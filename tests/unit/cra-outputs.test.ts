import { test } from "node:test";
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- assertions walk generated JSON
type Doc = Record<string, any>;
import assert from "node:assert/strict";
import { looksNonEnglish, missingRequired, srpSheet } from "../../src/server/compliance/srp";
import { policySections, securityTxt, type CvdPolicy } from "../../src/server/compliance/cvd";
import { buildCsaf, csafFileName, validateCsaf, type CsafInput } from "../../src/server/compliance/csaf";
import { missingDeclarationFields, renderDeclaration, suggestedProcedure } from "../../src/server/compliance/declaration";

const incident = { reference: "INC-2026-001", title: "Log4Shell in agent", awareAt: new Date("2026-09-20T08:00:00Z"), correctiveMeasureAt: null, vulnerabilityId: "CVE-2021-44228" };

test("SRP sheet: early warning fields in portal order; required gaps and language warnings", () => {
  const sheet = srpSheet({
    kind: "actively_exploited_vulnerability",
    stage: "early_warning",
    incident,
    manufacturer: { name: "Northstar Devices S.L.", address: null },
    products: [{ name: "Agent", version: "3.8.12" }, { name: "Agent", version: "3.8.11" }],
    content: { summary: "Remote code execution through JNDI lookups.", member_states: "ES, PT" },
    draft: { revision: 2, digest: `sha256:${"a".repeat(64)}` },
  });
  assert.deepEqual(sheet.slice(0, 7).map((f) => f.label), [
    "Notification type",
    "Title",
    "Summary",
    "Manufacturer",
    "Product name and version",
    "Member States where the product is available",
    "Date and time of awareness (UTC)",
  ]);
  const v = Object.fromEntries(sheet.map((f) => [f.label, f.value]));
  assert.equal(v["Notification type"], "Actively Exploited Vulnerability");
  assert.equal(v["Product name and version"], "Agent 3.8.12; Agent 3.8.11");
  assert.equal(v["Date and time of awareness (UTC)"], "2026-09-20T08:00:00Z");
  assert.equal(v["CVE ID"], "CVE-2021-44228", "falls back to the case's CVE");
  assert.match(v["Additional notes"], /INC-2026-001; draft revision 2, sha256:a{64}/);
  assert.deepEqual(missingRequired(sheet), []);

  const fin = srpSheet({ kind: "actively_exploited_vulnerability", stage: "final_report", incident, manufacturer: { name: "X", address: null }, products: [], content: {}, draft: null });
  assert.ok(missingRequired(fin).includes("Date the corrective or mitigating measure became available"));

  const si = srpSheet({ kind: "severe_incident", stage: "early_warning", incident, manufacturer: { name: "X", address: null }, products: [], content: { summary: "s", malicious_suspected: "Yes" }, draft: null });
  assert.equal(si[0].value, "Severe Incident");
  assert.ok(si.some((f) => f.label === "Suspected unlawful or malicious act" && f.value === "Yes"));

  assert.equal(looksNonEnglish("Se ha detectado una vulnerabilidad en el producto que permite la ejecución remota de código por parte de los atacantes."), true);
  assert.equal(looksNonEnglish("A vulnerability in the product allows remote code execution by attackers with network access to the update service."), false);
  assert.equal(looksNonEnglish("short"), false);
});

const policy: CvdPolicy = {
  contactEmail: "security@northstar.example",
  contactUrl: null,
  encryptionUrl: "https://northstar.example/pgp.asc",
  websiteUrl: "https://northstar.example",
  languages: "es, en",
  acknowledgeDays: 3,
  triageDays: 10,
  disclosureDays: 90,
  safeHarbor: true,
  intakeEnabled: true,
  extraTextEs: "",
  extraTextEn: "Bug bounty: none.",
};

test("CVD: bilingual policy and RFC 9116 security.txt", () => {
  const links = { intake: "https://r.example/trust/ns/security#report", advisories: "https://r.example/trust/ns/advisories" };
  const es = policySections("es", "Northstar", policy, links);
  assert.ok(es.some((s) => s.heading === "Puerto seguro"));
  assert.ok(es.flatMap((s) => s.body).some((b) => /INCIBE-CERT/.test(b)));
  assert.ok(es.flatMap((s) => s.body).some((b) => b.includes("3 días hábiles")));
  const en = policySections("en", "Northstar", { ...policy, safeHarbor: false }, { ...links, intake: null });
  assert.ok(!en.some((s) => s.heading === "Safe harbour"));
  assert.equal(en.at(-1)!.heading, "Additional information");

  const txt = securityTxt(policy, { policy: "https://r.example/trust/ns/security", intake: links.intake, advisories: links.advisories, canonical: "https://northstar.example/.well-known/security.txt" }, new Date("2026-10-01T00:00:00Z"));
  const lines = txt.trim().split("\n");
  assert.ok(lines.includes("Contact: mailto:security@northstar.example"));
  assert.ok(lines.includes("Contact: https://r.example/trust/ns/security#report"));
  assert.ok(lines.includes("Expires: 2027-10-01T00:00:00Z"), "Expires is required and under one year");
  assert.ok(lines.includes("Preferred-Languages: es,en"));
  assert.ok(lines.includes("CSAF: https://r.example/trust/ns/csaf/provider-metadata.json"));
  assert.ok(lines.includes("Canonical: https://northstar.example/.well-known/security.txt"));
  assert.equal(lines.filter((l) => l.startsWith("Expires:")).length, 1);
});

const csafInput = (): CsafInput => ({
  trackingId: "NS-SA-2026-001",
  title: "Log4Shell in Northstar Agent",
  status: "final",
  version: 1,
  initialReleaseDate: new Date("2026-09-25T10:00:00Z"),
  currentReleaseDate: new Date("2026-09-25T10:00:00Z"),
  revisionHistory: [{ date: new Date("2026-09-25T10:00:00Z"), number: 1, summary: "Initial version." }],
  tlp: "WHITE",
  lang: "en",
  publisher: { name: "Northstar", namespace: "https://northstar.example" },
  summary: "Agent 3.8.11 is affected; 3.8.12 contains the fix.",
  products: [
    { key: "r1", vendor: "Northstar", product: "Agent", version: "3.8.11" },
    { key: "r2", vendor: "Northstar", product: "Agent", version: "3.8.12" },
    { key: "r3", vendor: "Northstar", product: "Gateway", version: "1.0" },
  ],
  vulnerabilities: [
    {
      id: "GHSA-jfh8-c2jp-5v3q",
      aliases: ["CVE-2021-44228"],
      title: "Log4Shell",
      description: "JNDI lookup RCE",
      references: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
      statements: [
        { productKey: "r1", status: "affected", justification: null, impact: null, action: null },
        { productKey: "r2", status: "fixed", justification: null, impact: null, action: null },
        { productKey: "r3", status: "not_affected", justification: "component_not_present", impact: null, action: null },
      ],
    },
  ],
});

test("CSAF: product tree, statuses, flags and vendor fix; passes mandatory checks", () => {
  const doc = buildCsaf(csafInput()) as Doc;
  assert.deepEqual(validateCsaf(doc), []);
  assert.equal(doc.document.csaf_version, "2.0");
  assert.equal(doc.document.tracking.version, "1");
  assert.equal(doc.document.distribution.tlp.label, "WHITE");
  const v = doc.vulnerabilities[0];
  assert.equal(v.cve, "CVE-2021-44228");
  assert.deepEqual(v.ids, [{ system_name: "GitHub Security Advisory", text: "GHSA-jfh8-c2jp-5v3q" }]);
  assert.deepEqual(v.product_status, { known_affected: ["CSAFPID-0001"], known_not_affected: ["CSAFPID-0003"], fixed: ["CSAFPID-0002"] });
  assert.deepEqual(v.flags, [{ label: "component_not_present", product_ids: ["CSAFPID-0003"] }]);
  assert.equal(v.remediations[0].category, "vendor_fix");
  assert.match(v.remediations[0].details, /Update to Agent 3\.8\.12/);
  const branches = doc.product_tree.branches[0];
  assert.equal(branches.category, "vendor");
  assert.deepEqual(branches.branches.map((b: { name: string }) => b.name), ["Agent", "Gateway"]);
  assert.equal(csafFileName("NS-SA-2026-001"), "ns-sa-2026-001.json");
});

test("CSAF: validation catches missing action/impact statements and version drift", () => {
  const input = csafInput();
  input.vulnerabilities[0].statements = [{ productKey: "r1", status: "not_affected", justification: "made_up_reason", impact: null, action: null }];
  const doc = buildCsaf(input) as Doc;
  assert.deepEqual(validateCsaf(doc), [], "unknown justifications get an impact statement instead of a flag");
  doc.vulnerabilities[0].threats = [];
  assert.match(validateCsaf(doc).join(), /6\.1\.27\.9/);
  const drift = buildCsaf({ ...csafInput(), version: 2 }) as Doc;
  assert.match(validateCsaf(drift).join(), /6\.1\.14/);
  const bad = buildCsaf(csafInput()) as Doc;
  bad.vulnerabilities[0].product_status.known_affected.push("CSAFPID-9999");
  assert.match(validateCsaf(bad).join(), /undefined product id CSAFPID-9999/);
  const noAction = buildCsaf(csafInput()) as Doc;
  noAction.vulnerabilities[0].remediations = [];
  assert.match(validateCsaf(noAction).join(), /6\.1\.27\.10/);
});

test("EU declaration: Annex V in Spanish and English, Annex VI simplified text", () => {
  const c = {
    product_name: "Northstar Agent",
    product_type: "Endpoint monitoring agent",
    product_identification: "Versions 3.8.x",
    manufacturer_name: "Northstar Devices S.L.",
    manufacturer_address: "Calle Mayor 1, 28013 Madrid, España",
    procedure: "module_a",
    place: "Madrid",
    date: "2027-12-01",
    signatory_name: "Ana García",
    signatory_function: "CTO",
    declaration_url: "https://northstar.example/doc",
  };
  const es = renderDeclaration("es", c);
  assert.equal(es.title, "Declaración UE de conformidad");
  assert.equal(es.lines.length, 8);
  assert.match(es.lines[2].text, /exclusiva responsabilidad del fabricante/);
  assert.match(es.lines[4].text, /Reglamento \(UE\) 2024\/2847/);
  assert.match(es.lines[6].text, /Control interno \(módulo A\)/);
  assert.match(es.simplified, /^Por la presente, Northstar Devices S\.L\. declara .* https:\/\/northstar\.example\/doc$/);
  const en = renderDeclaration("en", c);
  assert.match(en.lines[2].text, /sole responsibility of the manufacturer/);
  assert.match(en.signature, /Madrid, 2027-12-01\nAna García, CTO/);
  assert.deepEqual(missingDeclarationFields(c), []);
  assert.ok(missingDeclarationFields({ ...c, signatory_name: "" }).length === 1);
  assert.equal(suggestedProcedure("default"), "module_a");
  assert.equal(suggestedProcedure("II"), "module_b_c");
  assert.equal(suggestedProcedure("critical"), "eucc");
});
