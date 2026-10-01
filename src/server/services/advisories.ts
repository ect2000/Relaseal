// Security advisories in CSAF 2.0, generated from the evidence graph (releases,
// findings, VEX decisions). Each publication is an immutable, digested revision.
import "server-only";
import { and, arrayOverlaps, asc, desc, eq, inArray, or, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import {
  advisoryRevisions,
  disclosurePolicies,
  organizations,
  products,
  releases,
  securityAdvisories,
  vulnerabilities,
  vulnerabilityDecisions,
  vulnerabilityOccurrences,
} from "../db/schema";
import { contentDigest } from "../domain/canonical";
import { buildCsaf, validateCsaf, type CsafStatement, type CsafVulnerability } from "../compliance/csaf";
import type { VexStatus } from "../domain/vex";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, type Actor } from "./core";
import { emitEvent } from "./events";

const TRACKING = /^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$/;

export async function createAdvisory(
  tx: Tx,
  actor: Actor,
  input: { title: string; vulnerabilityIds: string[]; releaseIds: string[]; summary?: string; trackingId?: string | null; tlp?: string },
) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const title = input.title.trim().slice(0, 200);
  if (title.length < 3) throw new ServiceError("Give the advisory a title.");
  const vulnerabilityIds = [...new Set(input.vulnerabilityIds.map((v) => v.trim()).filter(Boolean))].slice(0, 50);
  if (!vulnerabilityIds.length) throw new ServiceError("Add at least one vulnerability (CVE, GHSA or OSV id).");
  const releaseIds = [...new Set(input.releaseIds)].slice(0, 200);
  if (!releaseIds.length) throw new ServiceError("Select the releases the advisory covers.");
  const found = await tx.select({ id: releases.id }).from(releases).where(inArray(releases.id, releaseIds));
  if (found.length !== releaseIds.length) throw new ServiceError("A selected release was not found.", "not_found");
  let trackingId = input.trackingId?.trim() || "";
  if (!trackingId) {
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`advisory-ref:${actor.orgId}`}, 0))`);
    const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(securityAdvisories);
    const [org] = await systemDb().select({ slug: organizations.slug }).from(organizations).where(eq(organizations.id, actor.orgId));
    trackingId = `${(org?.slug ?? "org").toUpperCase().replace(/[^A-Z0-9]+/g, "-").slice(0, 20)}-SA-${new Date().getUTCFullYear()}-${String(n + 1).padStart(3, "0")}`;
  }
  if (!TRACKING.test(trackingId)) throw new ServiceError("Tracking ID: 3–63 letters, digits, dots, dashes or underscores.");
  const tlp = (["WHITE", "GREEN", "AMBER", "RED"] as const).find((t) => t === input.tlp) ?? "WHITE";
  const [row] = await tx
    .insert(securityAdvisories)
    .values({ organizationId: actor.orgId, trackingId, title, vulnerabilityIds, releaseIds, summary: (input.summary ?? "").trim().slice(0, 8000), tlp, createdBy: actor.userId })
    .onConflictDoNothing()
    .returning();
  if (!row) throw new ServiceError(`Tracking ID ${trackingId} is already used.`, "conflict");
  await audit(tx, actor, "advisory.created", "security_advisory", row.id, { trackingId, vulnerabilityIds });
  return row;
}

async function publisher(tx: Tx, orgId: string) {
  const [org] = await systemDb().select({ name: organizations.name, slug: organizations.slug }).from(organizations).where(eq(organizations.id, orgId));
  const [policy] = await tx.select().from(disclosurePolicies).limit(1);
  return {
    name: org?.name ?? "Manufacturer",
    namespace: policy?.websiteUrl ?? `${siteUrl()}/trust/${org?.slug ?? ""}`,
    contact: policy?.contactEmail ?? null,
    slug: org?.slug ?? "",
  };
}

const RANK: Record<string, number> = { affected: 4, under_investigation: 3, open: 3, fixed: 2, not_affected: 1 };

/** Builds the CSAF document for an advisory from current decisions (no persistence). */
export async function buildAdvisoryDocument(tx: Tx, advisoryId: string, next: { version: number; status: "draft" | "interim" | "final"; changeSummary: string; now?: Date }) {
  const [a] = await tx.select().from(securityAdvisories).where(eq(securityAdvisories.id, advisoryId)).limit(1);
  if (!a) throw new ServiceError("Advisory not found.", "not_found");
  const pub = await publisher(tx, a.organizationId);
  const rels = await tx
    .select({ id: releases.id, version: releases.version, product: products.name, manufacturer: products.manufacturerName })
    .from(releases)
    .innerJoin(products, eq(products.id, releases.productId))
    .where(inArray(releases.id, a.releaseIds.length ? a.releaseIds : ["00000000-0000-0000-0000-000000000000"]))
    .orderBy(asc(products.name), asc(releases.discoveredAt));
  const vulnRows = await tx
    .select()
    .from(vulnerabilities)
    .where(or(inArray(vulnerabilities.id, a.vulnerabilityIds), arrayOverlaps(vulnerabilities.aliases, a.vulnerabilityIds)));
  const occ = rels.length
    ? await tx
        .select({ id: vulnerabilityOccurrences.id, releaseId: vulnerabilityOccurrences.releaseId, vulnerabilityId: vulnerabilityOccurrences.vulnerabilityId, status: vulnerabilityOccurrences.status })
        .from(vulnerabilityOccurrences)
        .where(and(inArray(vulnerabilityOccurrences.releaseId, rels.map((r) => r.id)), inArray(vulnerabilityOccurrences.vulnerabilityId, vulnRows.length ? vulnRows.map((v) => v.id) : [""])))
    : [];
  const decisions = occ.length
    ? await tx.select().from(vulnerabilityDecisions).where(inArray(vulnerabilityDecisions.occurrenceId, occ.map((o) => o.id))).orderBy(desc(vulnerabilityDecisions.createdAt))
    : [];
  const latest = new Map<string, (typeof decisions)[number]>();
  for (const d of decisions) if (!latest.has(d.occurrenceId)) latest.set(d.occurrenceId, d);

  // One statement per (vulnerability, release): the most severe status across its components.
  const vulns: CsafVulnerability[] = a.vulnerabilityIds.map((requested) => {
    const v = vulnRows.find((x) => x.id === requested || x.aliases.includes(requested));
    const statements: CsafStatement[] = rels.map((r) => {
      const mine = occ.filter((o) => o.releaseId === r.id && v && o.vulnerabilityId === v.id);
      if (!mine.length) return { productKey: r.id, status: "not_affected" as VexStatus, justification: "component_not_present", impact: "The vulnerable component is not part of this release (per its SBOM).", action: null };
      const per = mine.map((o) => {
        const d = latest.get(o.id);
        return { status: (d?.vexStatus as VexStatus | undefined) ?? "open", d, accepted: d?.status === "ACCEPTED_RISK" };
      });
      const worst = per.sort((x, y) => RANK[y.status] - RANK[x.status])[0];
      return {
        productKey: r.id,
        status: worst.status as CsafStatement["status"],
        justification: worst.d?.justification ?? null,
        impact: worst.d?.impactStatement ?? null,
        action: worst.d?.actionStatement ?? null,
        acceptedRisk: worst.accepted,
      };
    });
    return {
      id: v?.id ?? requested,
      aliases: (v?.aliases ?? []).filter((x) => x !== (v?.id ?? requested)),
      title: v?.summary ?? null,
      description: v?.summary ?? null,
      references: v?.referenceUrls ?? [],
      statements,
    };
  });

  const previous = await tx.select().from(advisoryRevisions).where(eq(advisoryRevisions.advisoryId, a.id)).orderBy(asc(advisoryRevisions.version));
  const now = next.now ?? new Date();
  const history = [
    ...previous.map((p) => ({ date: p.createdAt, number: p.version, summary: p.changeSummary })),
    { date: now, number: next.version, summary: next.changeSummary || (next.version === 1 ? "Initial version." : "Update.") },
  ];
  const doc = buildCsaf({
    trackingId: a.trackingId,
    title: a.title,
    status: next.status,
    version: next.version,
    initialReleaseDate: a.initialReleaseDate ?? now,
    currentReleaseDate: now,
    revisionHistory: history,
    tlp: a.tlp,
    lang: "en",
    publisher: pub,
    summary: a.summary || a.title,
    products: rels.map((r) => ({ key: r.id, vendor: r.manufacturer ?? pub.name, product: r.product, version: r.version })),
    vulnerabilities: vulns,
  });
  return { doc, errors: validateCsaf(doc), advisory: a };
}

/** Publishes a new immutable revision (version + 1). */
export async function publishAdvisory(tx: Tx, actor: Actor, advisoryId: string, input: { status: "interim" | "final"; changeSummary: string }) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const [a] = await tx.select().from(securityAdvisories).where(eq(securityAdvisories.id, advisoryId)).for("update");
  if (!a) throw new ServiceError("Advisory not found.", "not_found");
  if (a.status === "final" && input.status === "interim") throw new ServiceError("A final advisory cannot go back to interim; publish a new final revision instead.");
  const version = a.version + 1;
  const now = new Date();
  const { doc, errors } = await buildAdvisoryDocument(tx, advisoryId, { version, status: input.status, changeSummary: input.changeSummary.trim().slice(0, 1000), now });
  if (errors.length) throw new ServiceError(`The advisory is not valid CSAF yet: ${errors.slice(0, 5).join("; ")}`);
  const digest = contentDigest(doc);
  await tx.insert(advisoryRevisions).values({ organizationId: actor.orgId, advisoryId, version, document: doc, digest, changeSummary: input.changeSummary.trim().slice(0, 1000), actorUserId: actor.userId });
  await tx
    .update(securityAdvisories)
    .set({ version, status: input.status, published: true, initialReleaseDate: a.initialReleaseDate ?? now, currentReleaseDate: now })
    .where(eq(securityAdvisories.id, advisoryId));
  await audit(tx, actor, "advisory.published", "security_advisory", advisoryId, { trackingId: a.trackingId, version, digest, status: input.status });
  await emitEvent(tx, actor.orgId, "advisory.published", { advisoryId, trackingId: a.trackingId, version, title: a.title });
  return { version, digest };
}

/** Public (no tenant context): published advisories of an organization, latest revision each. */
export async function publicAdvisories(orgId: string) {
  return systemDb()
    .select({ trackingId: securityAdvisories.trackingId, title: securityAdvisories.title, tlp: securityAdvisories.tlp, version: securityAdvisories.version, current: securityAdvisories.currentReleaseDate, initial: securityAdvisories.initialReleaseDate, status: securityAdvisories.status, document: advisoryRevisions.document, digest: advisoryRevisions.digest })
    .from(securityAdvisories)
    .innerJoin(advisoryRevisions, and(eq(advisoryRevisions.advisoryId, securityAdvisories.id), eq(advisoryRevisions.version, securityAdvisories.version)))
    .where(and(eq(securityAdvisories.organizationId, orgId), eq(securityAdvisories.published, true), eq(securityAdvisories.tlp, "WHITE")))
    .orderBy(desc(securityAdvisories.currentReleaseDate));
}
