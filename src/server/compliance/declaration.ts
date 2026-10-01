// EU declaration of conformity (CRA Art 28, Annex V) and simplified declaration
// (Annex VI), in Spanish and English. The declaration must be translated into the
// language(s) required by the Member State where the product is made available
// (Spain: Spanish). These texts are drafts for the manufacturer's legal review.

export type DocLang = "es" | "en";

export const DECLARATION_FIELDS = [
  { key: "product_name", label: "Product name", required: true },
  { key: "product_type", label: "Product type / model", required: true },
  { key: "product_identification", label: "Identification allowing traceability (versions, build ranges, serial ranges)", required: true },
  { key: "manufacturer_name", label: "Manufacturer name", required: true },
  { key: "manufacturer_address", label: "Manufacturer address", required: true },
  { key: "authorised_representative", label: "Authorised representative (name and address, if any)", required: false },
  { key: "other_legislation", label: "Other Union harmonisation legislation applied (if any)", required: false },
  { key: "standards", label: "Harmonised standards, common specifications or cybersecurity certifications used", required: false },
  { key: "procedure", label: "Conformity assessment procedure", required: true },
  { key: "notified_body", label: "Notified body: name and number (if involved)", required: false },
  { key: "certificate", label: "Certificate reference (if any)", required: false },
  { key: "additional_info", label: "Additional information", required: false },
  { key: "place", label: "Place of issue", required: true },
  { key: "date", label: "Date of issue", required: true },
  { key: "signatory_name", label: "Signed for and on behalf of — name", required: true },
  { key: "signatory_function", label: "Signatory function", required: true },
  { key: "declaration_url", label: "Web address of the full declaration (for the simplified declaration)", required: false },
] as const;

export type DeclarationKey = (typeof DECLARATION_FIELDS)[number]["key"];

export const PROCEDURES = {
  module_a: { en: "Internal control (module A), Annex VIII Part I", es: "Control interno (módulo A), anexo VIII, parte I" },
  module_b_c: { en: "EU-type examination (module B) followed by conformity to EU-type based on internal production control (module C), Annex VIII Parts II and III", es: "Examen UE de tipo (módulo B) seguido de la conformidad con el tipo basada en el control interno de la producción (módulo C), anexo VIII, partes II y III" },
  module_h: { en: "Conformity based on full quality assurance (module H), Annex VIII Part IV", es: "Conformidad basada en el pleno aseguramiento de la calidad (módulo H), anexo VIII, parte IV" },
  eucc: { en: "European cybersecurity certification scheme (Art 32(4)/(5))", es: "Esquema europeo de certificación de la ciberseguridad (art. 32, apartados 4 y 5)" },
} as const;

export type ProcedureKey = keyof typeof PROCEDURES;

/** Suggested procedure from the product's classification (Art 32). */
export function suggestedProcedure(cls: "default" | "I" | "II" | "critical"): ProcedureKey {
  if (cls === "critical") return "eucc";
  if (cls === "II") return "module_b_c";
  return "module_a";
}

export function missingDeclarationFields(c: Record<string, string>) {
  return DECLARATION_FIELDS.filter((f) => f.required && !(c[f.key] ?? "").trim()).map((f) => f.label);
}

export interface DeclarationLine {
  n: string;
  heading: string;
  text: string;
}

export function renderDeclaration(lang: DocLang, c: Record<string, string>): { title: string; lines: DeclarationLine[]; signature: string; simplified: string } {
  const es = lang === "es";
  const v = (k: string) => (c[k] ?? "").trim();
  const procedure = PROCEDURES[v("procedure") as ProcedureKey]?.[lang] ?? v("procedure");
  const reg = es ? "Reglamento (UE) 2024/2847 del Parlamento Europeo y del Consejo (Reglamento de Ciberresiliencia)" : "Regulation (EU) 2024/2847 of the European Parliament and of the Council (Cyber Resilience Act)";
  const lines: DeclarationLine[] = [
    { n: "1", heading: es ? "Producto con elementos digitales" : "Product with digital elements", text: `${v("product_name")} — ${v("product_type")}` },
    {
      n: "2",
      heading: es ? "Fabricante (y, en su caso, representante autorizado)" : "Manufacturer (and, where applicable, authorised representative)",
      text: [`${v("manufacturer_name")}, ${v("manufacturer_address")}`, v("authorised_representative")].filter(Boolean).join("\n"),
    },
    {
      n: "3",
      heading: es ? "Responsabilidad" : "Responsibility",
      text: es ? "La presente declaración de conformidad se expide bajo la exclusiva responsabilidad del fabricante." : "This declaration of conformity is issued under the sole responsibility of the manufacturer.",
    },
    { n: "4", heading: es ? "Objeto de la declaración" : "Object of the declaration", text: v("product_identification") },
    {
      n: "5",
      heading: es ? "Conformidad" : "Conformity",
      text: es
        ? `El objeto de la declaración descrito anteriormente es conforme con la legislación de armonización pertinente de la Unión: ${reg}${v("other_legislation") ? `; ${v("other_legislation")}` : ""}.`
        : `The object of the declaration described above is in conformity with the relevant Union harmonisation legislation: ${reg}${v("other_legislation") ? `; ${v("other_legislation")}` : ""}.`,
    },
    {
      n: "6",
      heading: es ? "Normas, especificaciones o certificaciones aplicadas" : "Standards, specifications or certifications applied",
      text: v("standards") || (es ? "Ninguna." : "None."),
    },
    {
      n: "7",
      heading: es ? "Procedimiento de evaluación de la conformidad y organismo notificado" : "Conformity assessment procedure and notified body",
      text: [procedure, v("notified_body") ? `${es ? "Organismo notificado" : "Notified body"}: ${v("notified_body")}` : "", v("certificate") ? `${es ? "Certificado" : "Certificate"}: ${v("certificate")}` : ""].filter(Boolean).join("\n"),
    },
    { n: "8", heading: es ? "Información adicional" : "Additional information", text: v("additional_info") || "—" },
  ];
  const signature = es
    ? `Firmado por y en nombre de: ${v("manufacturer_name")}\n${v("place")}, ${v("date")}\n${v("signatory_name")}, ${v("signatory_function")}`
    : `Signed for and on behalf of: ${v("manufacturer_name")}\n${v("place")}, ${v("date")}\n${v("signatory_name")}, ${v("signatory_function")}`;
  const url = v("declaration_url") || "[URL]";
  const simplified = es
    ? `Por la presente, ${v("manufacturer_name")} declara que el producto con elementos digitales de tipo ${v("product_type") || v("product_name")} es conforme con el Reglamento (UE) 2024/2847. El texto completo de la declaración UE de conformidad está disponible en la dirección de internet siguiente: ${url}`
    : `Hereby, ${v("manufacturer_name")} declares that the product with digital elements type ${v("product_type") || v("product_name")} is in compliance with Regulation (EU) 2024/2847. The full text of the EU declaration of conformity is available at the following internet address: ${url}`;
  return { title: es ? "Declaración UE de conformidad" : "EU declaration of conformity", lines, signature, simplified };
}
