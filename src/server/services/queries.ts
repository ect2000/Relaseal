// Read models for list screens and graph-style questions over the evidence graph.
import { and, desc, eq, ilike, inArray, isNull, or, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import {
  auditEvents,
  componentVersions,
  components,
  jobs,
  products,
  releases,
  sbomComponents,
  sboms,
  vulnerabilities,
  vulnerabilityOccurrences,
} from "../db/schema";
import { sortReleases } from "../domain/versions";
import { needsReview } from "../domain/vex";
import { loadPassport } from "./passport";

export async function releaseSummaries(tx: Tx, ids: string[]) {
  const out = [];
  for (const id of ids) {
    const p = await loadPassport(tx, id);
    out.push({
      id,
      version: p.release.version,
      productName: p.product.name,
      productSlug: p.product.slug,
      publishedAt: p.release.publishedAt ?? p.release.discoveredAt,
      prerelease: p.release.isPrerelease,
      source: p.release.source,
      percent: p.completeness.percent,
      complete: p.completeness.complete,
      required: p.completeness.required,
      pending: p.findings.filter((f) => needsReview(f.status)).length,
      findings: p.findings.length,
      approval: p.approvals[0] ?? null,
      digest: p.digest,
      components: p.sboms.find((s) => s.status === "parsed")?.componentCount ?? null,
      lastCollectedAt: p.release.lastCollectedAt,
    });
  }
  return out;
}

export async function productReleaseList(tx: Tx, productId: string, limit = 50) {
  const rows = await tx
    .select({ id: releases.id, version: releases.version, publishedAt: releases.publishedAt })
    .from(releases)
    .where(eq(releases.productId, productId));
  const ordered = sortReleases(rows).slice(0, limit);
  return { total: rows.length, items: await releaseSummaries(tx, ordered.map((r) => r.id)) };
}

export async function orgOverview(tx: Tx) {
  const productRows = await tx.select().from(products).where(isNull(products.archivedAt)).orderBy(products.name);
  const recent = await tx.select({ id: releases.id }).from(releases).orderBy(desc(releases.discoveredAt)).limit(8);
  const [pending] = await tx
    .select({ n: sql<number>`count(*)::int` })
    .from(vulnerabilityOccurrences)
    .where(inArray(vulnerabilityOccurrences.status, ["OPEN", "UNDER_REVIEW"]));
  const [releaseCount] = await tx.select({ n: sql<number>`count(*)::int` }).from(releases);
  const jobRows = await tx
    .select({ status: jobs.status, n: sql<number>`count(*)::int` })
    .from(jobs)
    .where(or(inArray(jobs.status, ["queued", "running"]), and(eq(jobs.status, "failed"), sql`${jobs.finishedAt} > now() - interval '7 days'`)))
    .groupBy(jobs.status);
  const failedJobs = await tx
    .select({ kind: jobs.kind, lastError: jobs.lastError, finishedAt: jobs.finishedAt })
    .from(jobs)
    .where(and(eq(jobs.status, "failed"), sql`${jobs.finishedAt} > now() - interval '7 days'`))
    .orderBy(desc(jobs.finishedAt))
    .limit(5);
  return {
    products: productRows,
    recent: await releaseSummaries(tx, recent.map((r) => r.id)),
    pendingFindings: pending.n,
    releaseCount: releaseCount.n,
    jobs: Object.fromEntries(jobRows.map((j) => [j.status, j.n])) as Record<string, number>,
    failedJobs,
  };
}

/** Vulnerability → affected releases across all products (graph query). */
export async function orgVulnerabilities(tx: Tx, filter: { status?: string; q?: string }) {
  const conds = [];
  if (filter.status === "pending") conds.push(inArray(vulnerabilityOccurrences.status, ["OPEN", "UNDER_REVIEW"]));
  if (filter.q) {
    const q = filter.q.trim().slice(0, 100);
    conds.push(or(ilike(vulnerabilities.id, `%${likeEscape(q)}%`), sql`${q} = any(${vulnerabilities.aliases})`, ilike(components.name, `%${likeEscape(q)}%`)));
  }
  const rows = await tx
    .select({
      occurrenceId: vulnerabilityOccurrences.id,
      status: vulnerabilityOccurrences.status,
      vulnerabilityId: vulnerabilities.id,
      aliases: vulnerabilities.aliases,
      severity: vulnerabilities.severity,
      summary: vulnerabilities.summary,
      component: components.name,
      componentIdentity: components.identity,
      version: componentVersions.version,
      releaseId: releases.id,
      releaseVersion: releases.version,
      productName: products.name,
      productSlug: products.slug,
    })
    .from(vulnerabilityOccurrences)
    .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
    .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
    .innerJoin(products, eq(products.id, releases.productId))
    .where(conds.length ? and(...conds) : undefined)
    .limit(2000);
  const groups = new Map<string, { id: string; aliases: string[]; severity: string; summary: string | null; components: Set<string>; occurrences: typeof rows }>();
  for (const r of rows) {
    const g = groups.get(r.vulnerabilityId) ?? { id: r.vulnerabilityId, aliases: r.aliases, severity: r.severity, summary: r.summary, components: new Set(), occurrences: [] };
    g.components.add(`${r.component}@${r.version}`);
    g.occurrences.push(r);
    groups.set(r.vulnerabilityId, g);
  }
  const rank: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
  return [...groups.values()].sort((a, b) => rank[a.severity] - rank[b.severity] || b.occurrences.length - a.occurrences.length);
}

/** Releases whose latest parsed SBOM contains a component (by name substring or purl). */
export async function releasesContainingComponent(tx: Tx, q: string, limit = 100) {
  return tx
    .selectDistinct({
      releaseId: releases.id,
      version: releases.version,
      productName: products.name,
      productSlug: products.slug,
      component: components.name,
      componentVersion: componentVersions.version,
      purl: componentVersions.purl,
    })
    .from(sbomComponents)
    .innerJoin(sboms, eq(sboms.id, sbomComponents.sbomId))
    .innerJoin(releases, eq(releases.id, sboms.releaseId))
    .innerJoin(products, eq(products.id, releases.productId))
    .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .where(and(eq(sboms.status, "parsed"), or(ilike(components.name, `%${q}%`), ilike(componentVersions.purl, `%${q}%`))))
    .limit(limit);
}

/** Escapes LIKE wildcards in user input. */
export function likeEscape(q: string) {
  return q.replace(/[%_\\]/g, (m) => `\\${m}`);
}

export async function search(tx: Tx, raw: string) {
  const q = raw.trim().slice(0, 100);
  if (q.length < 2) return null;
  const like = `%${likeEscape(q)}%`;
  const [productHits, releaseHits, vulnHits, componentHits] = await Promise.all([
    tx.select({ slug: products.slug, name: products.name }).from(products).where(ilike(products.name, like)).limit(10),
    tx
      .select({ id: releases.id, version: releases.version, commitSha: releases.commitSha, productSlug: products.slug, productName: products.name })
      .from(releases)
      .innerJoin(products, eq(products.id, releases.productId))
      .where(or(ilike(releases.version, like), ilike(releases.tagName, like), /^[0-9a-f]{6,40}$/i.test(q) ? ilike(releases.commitSha, `${q.toLowerCase()}%`) : sql`false`))
      .limit(20),
    tx
      .select({ id: vulnerabilities.id, aliases: vulnerabilities.aliases, severity: vulnerabilities.severity })
      .from(vulnerabilities)
      .innerJoin(vulnerabilityOccurrences, eq(vulnerabilityOccurrences.vulnerabilityId, vulnerabilities.id))
      .where(or(ilike(vulnerabilities.id, like), sql`exists (select 1 from unnest(${vulnerabilities.aliases}) a where a ilike ${like})`))
      .groupBy(vulnerabilities.id)
      .limit(20),
    releasesContainingComponent(tx, likeEscape(q), 30),
  ]);
  return { productHits, releaseHits, vulnHits, componentHits };
}

export async function auditPage(tx: Tx, opts: { entityId?: string; releaseId?: string; before?: number; limit?: number }) {
  const limit = Math.min(opts.limit ?? 50, 200);
  const conds = [];
  if (opts.before) conds.push(sql`${auditEvents.id} < ${opts.before}`);
  if (opts.releaseId)
    conds.push(or(eq(auditEvents.entityId, opts.releaseId), sql`${auditEvents.metadata}->>'releaseId' = ${opts.releaseId}`));
  else if (opts.entityId) conds.push(eq(auditEvents.entityId, opts.entityId));
  return tx
    .select()
    .from(auditEvents)
    .where(conds.length ? and(...conds) : undefined)
    .orderBy(desc(auditEvents.id))
    .limit(limit);
}

/** Server-side paginated component explorer for one SBOM. */
export async function sbomComponentPage(tx: Tx, sbomId: string, opts: { q?: string; page?: number; pageSize?: number }) {
  const pageSize = Math.min(opts.pageSize ?? 50, 200);
  const page = Math.max(1, opts.page ?? 1);
  const q = opts.q?.trim().slice(0, 100);
  const where = and(
    eq(sbomComponents.sbomId, sbomId),
    q ? or(ilike(components.name, `%${likeEscape(q)}%`), ilike(componentVersions.purl, `%${likeEscape(q)}%`), sql`exists (select 1 from unnest(${sbomComponents.licenses}) l where l ilike ${`%${likeEscape(q)}%`})`) : undefined,
  );
  const [count] = await tx
    .select({ n: sql<number>`count(*)::int` })
    .from(sbomComponents)
    .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .where(where);
  const rows = await tx
    .select({
      id: sbomComponents.id,
      name: components.name,
      ecosystem: components.ecosystem,
      namespace: components.namespace,
      version: componentVersions.version,
      purl: componentVersions.purl,
      licenses: sbomComponents.licenses,
      supplier: sbomComponents.supplier,
      scope: sbomComponents.scope,
    })
    .from(sbomComponents)
    .innerJoin(componentVersions, eq(componentVersions.id, sbomComponents.componentVersionId))
    .innerJoin(components, eq(components.id, componentVersions.componentId))
    .where(where)
    .orderBy(components.name, componentVersions.version)
    .limit(pageSize)
    .offset((page - 1) * pageSize);
  const licenseStats = await tx.execute<{ license: string; n: number }>(sql`
    select coalesce(l, 'Not declared') as license, count(*)::int as n
    from relaseal.sbom_components sc left join lateral unnest(case when cardinality(sc.licenses) = 0 then array[null::text] else sc.licenses end) l on true
    where sc.sbom_id = ${sbomId} group by 1 order by 2 desc limit 12`);
  return { total: count.n, page, pageSize, rows, licenseStats: [...licenseStats] };
}

export async function memberNames(orgUsers: { userId: string; name: string }[]) {
  return new Map(orgUsers.map((u) => [u.userId, u.name]));
}
