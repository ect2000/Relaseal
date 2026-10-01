// CSAF 2.0 security advisories (OASIS CSAF v2.0, profile "Security Advisory"; also
// satisfies the VEX profile's impact/action statement tests) built from Relaseal's
// vulnerability decisions. Pure: no I/O.
import type { VexStatus } from "../domain/vex";

export interface CsafProduct {
  key: string;
  vendor: string;
  product: string;
  version: string;
  purl?: string | null;
}

export interface CsafStatement {
  productKey: string;
  status: VexStatus | "open";
  justification: string | null;
  impact: string | null;
  action: string | null;
  acceptedRisk?: boolean;
}

export interface CsafVulnerability {
  id: string;
  aliases: string[];
  title: string | null;
  description: string | null;
  references: string[];
  statements: CsafStatement[];
}

export interface CsafInput {
  trackingId: string;
  title: string;
  status: "draft" | "interim" | "final";
  version: number;
  initialReleaseDate: Date;
  currentReleaseDate: Date;
  revisionHistory: { date: Date; number: number; summary: string }[];
  tlp: "WHITE" | "GREEN" | "AMBER" | "RED";
  lang: "en" | "es";
  publisher: { name: string; namespace: string; contact?: string | null };
  summary: string;
  products: CsafProduct[];
  vulnerabilities: CsafVulnerability[];
  generator?: string;
}

const JUSTIFICATION_FLAGS = new Set([
  "component_not_present",
  "vulnerable_code_not_present",
  "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary",
  "inline_mitigations_already_exist",
]);

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
const pid = (i: number) => `CSAFPID-${String(i + 1).padStart(4, "0")}`;

function idSystem(id: string) {
  if (id.startsWith("GHSA-")) return "GitHub Security Advisory";
  if (id.startsWith("EUVD-")) return "EUVD";
  if (id.startsWith("PYSEC-") || id.startsWith("GO-") || id.startsWith("RUSTSEC-")) return "OSV";
  return "OSV";
}

export function buildCsaf(input: CsafInput): Record<string, unknown> {
  const ids = new Map(input.products.map((p, i) => [p.key, pid(i)]));
  // product_tree: vendor → product name → version.
  const vendors = new Map<string, Map<string, CsafProduct[]>>();
  for (const p of input.products) {
    const byName = vendors.get(p.vendor) ?? new Map<string, CsafProduct[]>();
    byName.set(p.product, [...(byName.get(p.product) ?? []), p]);
    vendors.set(p.vendor, byName);
  }
  const branches = [...vendors.entries()].map(([vendor, byName]) => ({
    category: "vendor",
    name: vendor,
    branches: [...byName.entries()].map(([name, versions]) => ({
      category: "product_name",
      name,
      branches: versions.map((v) => ({
        category: "product_version",
        name: v.version,
        product: {
          name: `${name} ${v.version}`,
          product_id: ids.get(v.key)!,
          ...(v.purl ? { product_identification_helper: { purl: v.purl } } : {}),
        },
      })),
    })),
  }));

  const vulnerabilities = input.vulnerabilities.map((v) => {
    const cve = [v.id, ...v.aliases].find((x) => /^CVE-\d{4}-\d{4,}$/.test(x)) ?? null;
    const otherIds = [v.id, ...v.aliases].filter((x) => x !== cve).slice(0, 10);
    const by = (s: CsafStatement["status"]) => v.statements.filter((x) => x.status === s).map((x) => ids.get(x.productKey)!).filter(Boolean);
    const affected = v.statements.filter((s) => s.status === "affected");
    const notAffected = v.statements.filter((s) => s.status === "not_affected");
    const fixedIds = by("fixed");
    const product_status: Record<string, string[]> = {};
    if (affected.length) product_status.known_affected = affected.map((s) => ids.get(s.productKey)!);
    if (notAffected.length) product_status.known_not_affected = notAffected.map((s) => ids.get(s.productKey)!);
    if (fixedIds.length) product_status.fixed = fixedIds;
    const investigating = [...by("under_investigation"), ...by("open")];
    if (investigating.length) product_status.under_investigation = investigating;

    // Not affected: a flag when the justification is a CSAF label, otherwise an impact statement.
    const flags = [...new Set(notAffected.map((s) => s.justification).filter((j): j is string => !!j && JUSTIFICATION_FLAGS.has(j)))].map((label) => ({
      label,
      product_ids: notAffected.filter((s) => s.justification === label).map((s) => ids.get(s.productKey)!),
    }));
    const threats = notAffected
      .filter((s) => !s.justification || !JUSTIFICATION_FLAGS.has(s.justification) || s.impact)
      .map((s) => ({ category: "impact", details: s.impact || "Not affected (see vendor assessment).", product_ids: [ids.get(s.productKey)!] }));

    // Affected: vendor fix when a fixed release exists in this advisory, else the recorded action.
    const fixedVersions = v.statements.filter((s) => s.status === "fixed").map((s) => input.products.find((p) => p.key === s.productKey)).filter(Boolean) as CsafProduct[];
    const remediations: Record<string, unknown>[] = [];
    for (const s of affected) {
      const id = ids.get(s.productKey)!;
      const product = input.products.find((p) => p.key === s.productKey)!;
      const fix = fixedVersions.find((f) => f.product === product.product);
      if (fix) remediations.push({ category: "vendor_fix", details: `Update to ${fix.product} ${fix.version}.${s.action ? ` ${s.action}` : ""}`, product_ids: [id] });
      else if (s.acceptedRisk) remediations.push({ category: "no_fix_planned", details: s.action || "No fix is planned; see the vendor assessment.", product_ids: [id] });
      else if (s.action) remediations.push({ category: "mitigation", details: s.action, product_ids: [id] });
      else remediations.push({ category: "none_available", details: "No fix is available yet. This advisory will be updated.", product_ids: [id] });
    }
    if (fixedIds.length) remediations.push({ category: "vendor_fix", details: "These releases contain the fix.", product_ids: fixedIds });

    return {
      ...(cve ? { cve } : {}),
      ...(otherIds.length ? { ids: otherIds.map((text) => ({ system_name: idSystem(text), text })) } : {}),
      ...(v.title ? { title: v.title.slice(0, 500) } : {}),
      notes: [{ category: "description", title: "Vulnerability description", text: v.description || v.title || v.id }],
      product_status,
      ...(flags.length ? { flags } : {}),
      ...(threats.length ? { threats } : {}),
      ...(remediations.length ? { remediations } : {}),
      ...(v.references.length ? { references: v.references.slice(0, 20).map((url) => ({ category: "external", summary: "Reference", url })) } : {}),
    };
  });

  return {
    document: {
      category: "csaf_security_advisory",
      csaf_version: "2.0",
      distribution: { tlp: { label: input.tlp } },
      lang: input.lang,
      notes: [{ category: "summary", title: input.lang === "es" ? "Resumen" : "Summary", text: input.summary || input.title }],
      publisher: {
        category: "vendor",
        name: input.publisher.name,
        namespace: input.publisher.namespace,
        ...(input.publisher.contact ? { contact_details: input.publisher.contact } : {}),
      },
      title: input.title,
      tracking: {
        current_release_date: iso(input.currentReleaseDate),
        generator: { engine: { name: input.generator ?? "Relaseal" } },
        id: input.trackingId,
        initial_release_date: iso(input.initialReleaseDate),
        revision_history: input.revisionHistory.map((r) => ({ date: iso(r.date), number: String(r.number), summary: r.summary || "Update." })),
        status: input.status,
        version: String(input.version),
      },
    },
    product_tree: { branches },
    vulnerabilities,
  };
}

type J = Record<string, unknown>;

/**
 * Checks the CSAF 2.0 required fields and a subset of the mandatory tests (6.1.1 product
 * ids defined, 6.1.2 unique, 6.1.27.9 impact statement, 6.1.27.10 action statement,
 * revision history / version consistency). Returns human-readable problems.
 */
export function validateCsaf(doc: J): string[] {
  const errs: string[] = [];
  const d = (doc.document ?? {}) as J;
  const t = (d.tracking ?? {}) as J;
  const pub = (d.publisher ?? {}) as J;
  if (d.csaf_version !== "2.0") errs.push("document.csaf_version must be 2.0");
  if (!d.category) errs.push("document.category is required");
  if (!d.title) errs.push("document.title is required");
  if (!pub.name || !pub.category || !/^https?:\/\//.test(String(pub.namespace ?? ""))) errs.push("document.publisher needs category, name and an http(s) namespace");
  for (const k of ["id", "status", "version", "initial_release_date", "current_release_date"]) if (!t[k]) errs.push(`document.tracking.${k} is required`);
  const history = (t.revision_history ?? []) as J[];
  if (!history.length) errs.push("document.tracking.revision_history needs at least one entry");
  if (history.length && String(history[history.length - 1].number) !== String(t.version)) errs.push("tracking.version must equal the last revision_history number (6.1.14)");

  const defined: string[] = [];
  const walk = (b: J[]) => {
    for (const x of b ?? []) {
      const p = x.product as J | undefined;
      if (p?.product_id) defined.push(String(p.product_id));
      walk((x.branches ?? []) as J[]);
    }
  };
  walk((((doc.product_tree ?? {}) as J).branches ?? []) as J[]);
  const dup = defined.filter((x, i) => defined.indexOf(x) !== i);
  if (dup.length) errs.push(`Duplicate product ids (6.1.2): ${[...new Set(dup)].join(", ")}`);
  const known = new Set(defined);

  for (const [i, v] of ((doc.vulnerabilities ?? []) as J[]).entries()) {
    const st = (v.product_status ?? {}) as Record<string, string[]>;
    const refs = [
      ...Object.values(st).flat(),
      ...((v.flags ?? []) as J[]).flatMap((f) => (f.product_ids ?? []) as string[]),
      ...((v.threats ?? []) as J[]).flatMap((f) => (f.product_ids ?? []) as string[]),
      ...((v.remediations ?? []) as J[]).flatMap((f) => (f.product_ids ?? []) as string[]),
    ];
    for (const r of refs) if (!known.has(r)) errs.push(`vulnerabilities[${i}] references undefined product id ${r} (6.1.1)`);
    if (!v.cve && !((v.ids ?? []) as J[]).length) errs.push(`vulnerabilities[${i}] needs a cve or ids`);
    const covered = (ids: string[]) => new Set(ids);
    const notAff = st.known_not_affected ?? [];
    const impactIds = covered([...((v.flags ?? []) as J[]).flatMap((f) => f.product_ids as string[]), ...((v.threats ?? []) as J[]).filter((x) => x.category === "impact").flatMap((x) => x.product_ids as string[])]);
    for (const p of notAff) if (!impactIds.has(p)) errs.push(`vulnerabilities[${i}]: ${p} is known_not_affected without an impact statement (6.1.27.9)`);
    const actionIds = covered(((v.remediations ?? []) as J[]).flatMap((x) => x.product_ids as string[]));
    for (const p of st.known_affected ?? []) if (!actionIds.has(p)) errs.push(`vulnerabilities[${i}]: ${p} is known_affected without an action statement (6.1.27.10)`);
  }
  return errs;
}

/** CSAF file name for a tracking id (CSAF 2.0 section 5.1). */
export function csafFileName(trackingId: string) {
  return `${trackingId.toLowerCase().replace(/[^+\-a-z0-9]+/g, "_")}.json`;
}
