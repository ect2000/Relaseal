import { createHash } from "node:crypto";
import { and, eq, inArray } from "drizzle-orm";
import { withOrg, type Tx } from "../db/client";
import { componentVersions, components, releases, sbomComponents, sbomDocuments, sboms } from "../db/schema";
import { detectAndParse, SbomError, SBOM_MAX_BYTES, type ParsedComponent } from "../providers/sbom/parse";
import { enqueue } from "../jobs/queue";
import { audit, captureEvidence, ServiceError, type Actor } from "./core";

/** Release-asset names treated as SBOMs during collection. */
export const SBOM_ASSET_PATTERN = /(sbom|bom|cyclonedx|\.cdx|spdx)[^/]*\.json$/i;
const CHUNK = 1000;

/**
 * Releases often ship one SBOM per platform artifact. Auto-import picks one
 * representative document: a generic SBOM name first, then linux/amd64, then the
 * first match. The others remain listed as artifacts and can be uploaded manually.
 */
export function pickSbomAsset<T extends { name: string; sizeBytes: number }>(assets: T[], maxBytes: number): T | null {
  const candidates = assets.filter((a) => SBOM_ASSET_PATTERN.test(a.name) && a.sizeBytes <= maxBytes);
  const score = (n: string) => {
    const l = n.toLowerCase();
    if (/^(s?bom|cyclonedx|spdx)([._-](cdx|spdx|cyclonedx))?\.json$/.test(l)) return 3;
    if (/linux/.test(l) && /(amd64|x86_64)/.test(l)) return 2;
    return 1;
  };
  return candidates.sort((a, b) => score(b.name) - score(a.name) || a.name.localeCompare(b.name))[0] ?? null;
}

function chunks<T>(list: T[], n = CHUNK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < list.length; i += n) out.push(list.slice(i, i + n));
  return out;
}

async function upsertComponents(tx: Tx, orgId: string, parsed: ParsedComponent[]) {
  const byIdentity = new Map<string, ParsedComponent>();
  parsed.forEach((c) => byIdentity.set(c.identity, c));
  const compIds = new Map<string, string>();
  for (const part of chunks([...byIdentity.values()])) {
    await tx
      .insert(components)
      .values(part.map((c) => ({ organizationId: orgId, identity: c.identity, ecosystem: c.ecosystem, namespace: c.namespace, name: c.name })))
      .onConflictDoNothing();
    const rows = await tx
      .select({ id: components.id, identity: components.identity })
      .from(components)
      .where(inArray(components.identity, part.map((c) => c.identity)));
    rows.forEach((r) => compIds.set(r.identity, r.id));
  }
  const versionKey = (c: ParsedComponent) => `${compIds.get(c.identity)}|${c.version}`;
  const uniq = new Map<string, ParsedComponent>();
  parsed.forEach((c) => uniq.set(versionKey(c), c));
  const cvIds = new Map<string, string>();
  for (const part of chunks([...uniq.values()])) {
    await tx
      .insert(componentVersions)
      .values(part.map((c) => ({ organizationId: orgId, componentId: compIds.get(c.identity)!, version: c.version, purl: c.purl })))
      .onConflictDoNothing();
    const ids = [...new Set(part.map((c) => compIds.get(c.identity)!))];
    const rows = await tx
      .select({ id: componentVersions.id, componentId: componentVersions.componentId, version: componentVersions.version })
      .from(componentVersions)
      .where(inArray(componentVersions.componentId, ids));
    rows.forEach((r) => cvIds.set(`${r.componentId}|${r.version}`, r.id));
  }
  return (c: ParsedComponent) => cvIds.get(versionKey(c))!;
}

export async function importSbom(
  actor: Actor,
  releaseId: string,
  raw: string,
  origin: { source: "upload" | "release_asset"; sourceRef: string; sourceUrl?: string | null; provider?: string },
) {
  if (raw.length > SBOM_MAX_BYTES) throw new ServiceError("SBOM exceeds the 50 MB limit.");
  const rawSha256 = createHash("sha256").update(raw).digest("hex");
  let parsed;
  try {
    parsed = detectAndParse(raw);
  } catch (e) {
    throw new ServiceError(e instanceof SbomError ? e.message : "SBOM could not be parsed.");
  }
  return withOrg(actor.orgId, async (tx) => {
    const [rel] = await tx.select({ id: releases.id, productId: releases.productId, version: releases.version }).from(releases).where(eq(releases.id, releaseId));
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    const dup = await tx.select({ id: sboms.id }).from(sboms).where(and(eq(sboms.releaseId, releaseId), eq(sboms.rawSha256, rawSha256)));
    if (dup.length) throw new ServiceError("This exact SBOM is already attached to the release.", "conflict");
    const [sbom] = await tx
      .insert(sboms)
      .values({
        organizationId: actor.orgId,
        releaseId,
        format: parsed.format,
        specVersion: parsed.specVersion,
        source: origin.source,
        sourceRef: origin.sourceRef.slice(0, 300),
        rawSha256,
        sizeBytes: Buffer.byteLength(raw),
        componentCount: parsed.components.length,
        tool: parsed.tool,
        documentSerial: parsed.serial,
        status: "parsed",
        warnings: parsed.warnings,
        createdBy: actor.userId,
      })
      .returning();
    await tx.insert(sbomDocuments).values({ sbomId: sbom.id, organizationId: actor.orgId, raw });
    const cvFor = await upsertComponents(tx, actor.orgId, parsed.components);
    for (const part of chunks(parsed.components)) {
      await tx.insert(sbomComponents).values(
        part.map((c) => ({
          organizationId: actor.orgId,
          sbomId: sbom.id,
          componentVersionId: cvFor(c),
          bomRef: c.bomRef,
          licenses: c.licenses,
          scope: c.scope,
          supplier: c.supplier,
          hashes: c.hashes,
        })),
      );
    }
    const licensed = parsed.components.filter((c) => c.licenses.length).length;
    await captureEvidence(tx, actor, {
      productId: rel.productId,
      releaseId,
      type: "SBOM",
      title: `${parsed.format === "cyclonedx" ? "CycloneDX" : "SPDX"} SBOM (${parsed.components.length} components)`,
      source: origin.source === "upload" ? "upload" : (origin.provider ?? "github"),
      sourceType: `${parsed.format}_json`,
      externalId: rawSha256,
      sourceUrl: origin.sourceUrl ?? null,
      normalized: {
        format: parsed.format,
        specVersion: parsed.specVersion,
        sha256: rawSha256,
        components: parsed.components.length,
        withLicense: licensed,
        withPurl: parsed.components.filter((c) => c.purl).length,
        tool: parsed.tool,
        serial: parsed.serial,
        subject: parsed.subject,
        file: origin.sourceRef,
      },
      links: [{ entityType: "sbom", entityId: sbom.id }],
    });
    await audit(tx, actor, "sbom.imported", "sbom", sbom.id, { releaseId, format: parsed.format, components: parsed.components.length, sha256: rawSha256, source: origin.source });
    await enqueue(tx, actor.orgId, "release.scan", { releaseId }, { dedupeKey: `scan:${releaseId}` });
    return sbom;
  });
}
