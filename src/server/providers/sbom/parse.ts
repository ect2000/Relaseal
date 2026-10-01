// SBOM parsing: CycloneDX JSON (1.2–1.6) and SPDX JSON (2.2–2.3) into a normalized
// component list. Input is untrusted: sizes, counts and nesting depth are bounded and
// every field is type-checked before use. The original document is stored verbatim
// elsewhere; this module never invents a proprietary SBOM format.
import { componentIdentity, parsePurl } from "@/server/domain/purl";

export const SBOM_MAX_BYTES = 50 * 1024 * 1024;
export const SBOM_MAX_COMPONENTS = 100_000;
const MAX_DEPTH = 32;

export interface ParsedComponent {
  name: string;
  version: string;
  purl: string | null;
  ecosystem: string;
  namespace: string | null;
  identity: string;
  licenses: string[];
  scope: string | null;
  supplier: string | null;
  bomRef: string | null;
  hashes: Record<string, string>;
}

export interface ParsedSbom {
  format: "cyclonedx" | "spdx";
  specVersion: string | null;
  serial: string | null;
  tool: string | null;
  subject: { name: string; version: string | null } | null;
  components: ParsedComponent[];
  warnings: string[];
}

export class SbomError extends Error {}

const str = (v: unknown, max = 1024): string | null =>
  typeof v === "string" && v.length > 0 ? v.slice(0, max) : null;
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const obj = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

const HASH_ALG: Record<string, string> = {
  "SHA-1": "sha1", SHA1: "sha1",
  "SHA-256": "sha256", SHA256: "sha256",
  "SHA-384": "sha384", SHA384: "sha384",
  "SHA-512": "sha512", SHA512: "sha512",
};

function component(
  name: string,
  version: string | null,
  purlRaw: string | null,
  extra: Partial<ParsedComponent>,
): ParsedComponent {
  const p = purlRaw ? parsePurl(purlRaw) : null;
  const ecosystem = p?.type ?? "unknown";
  const namespace = p?.namespace ?? null;
  const pname = p?.name ?? name;
  return {
    name: name.slice(0, 512),
    version: (version ?? p?.version ?? "").slice(0, 256),
    purl: p ? purlRaw!.slice(0, 2048) : null,
    ecosystem,
    namespace,
    identity: p ? componentIdentity({ type: ecosystem, namespace, name: pname }) : `unknown:${name.toLowerCase().slice(0, 512)}`,
    licenses: [],
    scope: null,
    supplier: null,
    bomRef: null,
    hashes: {},
    ...extra,
  };
}

export function detectAndParse(raw: string): ParsedSbom {
  if (raw.length > SBOM_MAX_BYTES) throw new SbomError("SBOM exceeds the 50 MB limit.");
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch {
    throw new SbomError("SBOM is not valid JSON. CycloneDX JSON and SPDX JSON are supported; XML and tag-value are not yet.");
  }
  const d = obj(doc);
  if (!d) throw new SbomError("SBOM root must be a JSON object.");
  if (d.bomFormat === "CycloneDX") return parseCycloneDx(d);
  if (typeof d.spdxVersion === "string") return parseSpdx(d);
  if (d["@context"] && JSON.stringify(d["@context"]).includes("spdx"))
    throw new SbomError("SPDX 3.0 JSON-LD is not supported yet. Export SPDX 2.3 JSON or CycloneDX JSON.");
  throw new SbomError("Unrecognised SBOM format. Expected CycloneDX JSON (bomFormat) or SPDX 2.x JSON (spdxVersion).");
}

function cdxLicenses(v: unknown): string[] {
  const out: string[] = [];
  for (const entry of arr(v)) {
    const e = obj(entry);
    if (!e) continue;
    const expr = str(e.expression, 512);
    if (expr) out.push(expr);
    const lic = obj(e.license);
    const id = lic && (str(lic.id, 128) ?? str(lic.name, 256));
    if (id) out.push(id);
  }
  return [...new Set(out)];
}

function cdxTool(meta: Record<string, unknown> | null): string | null {
  if (!meta) return null;
  const tools = meta.tools;
  const list = Array.isArray(tools) ? tools : arr(obj(tools)?.components);
  const t = obj(list[0]);
  if (!t) return null;
  const name = str(t.name, 128);
  const ver = str(t.version, 64);
  return name ? (ver ? `${name} ${ver}` : name) : null;
}

export function parseCycloneDx(d: Record<string, unknown>): ParsedSbom {
  const warnings: string[] = [];
  const specVersion = str(d.specVersion, 16);
  if (specVersion && !/^1\.[2-7]$/.test(specVersion)) warnings.push(`CycloneDX specVersion ${specVersion} is outside the tested range 1.2–1.6.`);
  const meta = obj(d.metadata);
  const subj = obj(meta?.component);
  const components: ParsedComponent[] = [];
  let unnamed = 0;
  const walk = (list: unknown, depth: number) => {
    if (depth > MAX_DEPTH) throw new SbomError("SBOM component nesting is too deep.");
    for (const item of arr(list)) {
      if (components.length >= SBOM_MAX_COMPONENTS) throw new SbomError(`SBOM has more than ${SBOM_MAX_COMPONENTS} components.`);
      const c = obj(item);
      if (!c) continue;
      const name = str(c.name, 512);
      if (!name) {
        unnamed++;
        continue;
      }
      const hashes: Record<string, string> = {};
      for (const h of arr(c.hashes)) {
        const ho = obj(h);
        const alg = ho && HASH_ALG[String(ho.alg)];
        const content = ho && str(ho.content, 256);
        if (alg && content && /^[0-9a-fA-F]+$/.test(content)) hashes[alg] = content.toLowerCase();
      }
      const supplier = str(obj(c.supplier)?.name, 256) ?? str(c.publisher, 256) ?? str(c.author, 256);
      components.push(
        component(name, str(c.version, 256), str(c.purl, 2048), {
          licenses: cdxLicenses(c.licenses),
          scope: str(c.scope, 32),
          supplier,
          bomRef: str(c["bom-ref"], 512),
          hashes,
        }),
      );
      walk(c.components, depth + 1);
    }
  };
  walk(d.components, 0);
  if (unnamed) warnings.push(`${unnamed} component(s) without a name were skipped.`);
  const withoutVersion = components.filter((c) => !c.version).length;
  if (withoutVersion) warnings.push(`${withoutVersion} component(s) have no version; vulnerability matching is not possible for them.`);
  return {
    format: "cyclonedx",
    specVersion,
    serial: str(d.serialNumber, 256),
    tool: cdxTool(meta),
    subject: subj && str(subj.name) ? { name: str(subj.name)!, version: str(subj.version, 256) } : null,
    components,
    warnings,
  };
}

const NOASSERTION = new Set(["NOASSERTION", "NONE"]);

export function parseSpdx(d: Record<string, unknown>): ParsedSbom {
  const warnings: string[] = [];
  const specVersion = str(d.spdxVersion, 16);
  if (specVersion && !/^SPDX-2\.[0-3]$/.test(specVersion)) warnings.push(`${specVersion} is outside the tested range SPDX-2.2–2.3.`);
  const described = new Set<string>(arr(d.documentDescribes).map((x) => String(x)));
  for (const r of arr(d.relationships)) {
    const ro = obj(r);
    if (ro && ro.relationshipType === "DESCRIBES" && ro.spdxElementId === "SPDXRef-DOCUMENT")
      described.add(String(ro.relatedSpdxElement));
  }
  const packages = arr(d.packages);
  if (packages.length > SBOM_MAX_COMPONENTS) throw new SbomError(`SBOM has more than ${SBOM_MAX_COMPONENTS} packages.`);
  let subject: ParsedSbom["subject"] = null;
  const components: ParsedComponent[] = [];
  for (const item of packages) {
    const p = obj(item);
    if (!p) continue;
    const name = str(p.name, 512);
    if (!name) continue;
    const spdxId = String(p.SPDXID ?? "");
    let purl: string | null = null;
    for (const ref of arr(p.externalRefs)) {
      const r = obj(ref);
      if (r && r.referenceType === "purl") purl = str(r.referenceLocator, 2048);
    }
    if (described.has(spdxId)) {
      subject = { name, version: str(p.versionInfo, 256) };
      continue;
    }
    const licenses = [str(p.licenseConcluded, 512), str(p.licenseDeclared, 512)]
      .filter((l): l is string => !!l && !NOASSERTION.has(l));
    const hashes: Record<string, string> = {};
    for (const c of arr(p.checksums)) {
      const co = obj(c);
      const alg = co && HASH_ALG[String(co.algorithm)];
      const v = co && str(co.checksumValue, 256);
      if (alg && v && /^[0-9a-fA-F]+$/.test(v)) hashes[alg] = v.toLowerCase();
    }
    const supplierRaw = str(p.supplier, 256);
    components.push(
      component(name, str(p.versionInfo, 256), purl, {
        licenses: [...new Set(licenses)],
        supplier: supplierRaw && !NOASSERTION.has(supplierRaw) ? supplierRaw.replace(/^(Organization|Person):\s*/, "") : null,
        bomRef: spdxId || null,
        hashes,
      }),
    );
  }
  const creators = arr(obj(d.creationInfo)?.creators).map(String);
  const tool = creators.find((c) => c.startsWith("Tool:"))?.slice(5).trim() ?? null;
  return {
    format: "spdx",
    specVersion,
    serial: str(d.documentNamespace, 512),
    tool,
    subject,
    components,
    warnings,
  };
}
