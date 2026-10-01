// "Ask Relaseal": deterministic retrieval over the evidence graph. Evidence first —
// this answers on its own; an optional AI provider may only rephrase from these records.
import { and, desc, eq, ilike, inArray, isNull, or, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import {
  components,
  componentVersions,
  products,
  releases,
  requirementMappings,

  vulnerabilities,
  vulnerabilityDecisions,
  vulnerabilityOccurrences,
} from "../db/schema";
import { STATUS_LABEL } from "../domain/vex";
import { sortReleases } from "../domain/versions";
import { likeEscape, releasesContainingComponent, releaseSummaries } from "../services/queries";
import { releaseDiff } from "../services/exports";

export interface AssistantRecord {
  ref: string;
  type: "release" | "finding" | "decision" | "component" | "requirement" | "diff";
  label: string;
  href: string;
  facts: Record<string, string | number | null>;
}

export interface AssistantResult {
  intent: string;
  title: string;
  summary: string;
  records: AssistantRecord[];
}

const VULN_ID = /\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|GO-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|OSV-\d{4}-\d+)\b/i;
const VERSION = /\bv?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?\b/g;

export const EXAMPLES = [
  "Which releases are affected by CVE-2021-23337?",
  "Why was CVE-2021-23337 marked not affected?",
  "Which releases contain openssl?",
  "Which releases are missing an SBOM?",
  "Which findings are awaiting a decision?",
  "What changed between v0.73.0 and v0.74.0?",
  "Which CRA requirements are not assessed?",
];

export async function answer(tx: Tx, orgSlug: string, question: string): Promise<AssistantResult> {
  const q = question.trim().slice(0, 500);
  const lower = q.toLowerCase();
  const base = `/app/${orgSlug}`;
  const relHref = (productSlug: string, id: string, tab?: string) => `${base}/products/${productSlug}/releases/${id}${tab ? `?tab=${tab}` : ""}`;
  const vuln = VULN_ID.exec(q)?.[0].toUpperCase();

  // Why was X marked …? → decision history
  if (vuln && /\bwhy\b|justif|decision|marked|explain/.test(lower)) {
    const rows = await tx
      .select({
        occ: vulnerabilityOccurrences.id,
        vid: vulnerabilities.id,
        status: vulnerabilityOccurrences.status,
        component: components.name,
        version: componentVersions.version,
        releaseId: releases.id,
        release: releases.version,
        productSlug: products.slug,
        product: products.name,
      })
      .from(vulnerabilityOccurrences)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
      .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
      .innerJoin(products, eq(products.id, releases.productId))
      .where(sql`${vulnerabilities.id} = ${vuln} or ${vuln} = any(${vulnerabilities.aliases})`);
    const decisions = rows.length
      ? await tx.select().from(vulnerabilityDecisions).where(inArray(vulnerabilityDecisions.occurrenceId, rows.map((r) => r.occ))).orderBy(desc(vulnerabilityDecisions.createdAt))
      : [];
    const records: AssistantRecord[] = decisions.slice(0, 30).map((d, i) => {
      const r = rows.find((x) => x.occ === d.occurrenceId)!;
      return {
        ref: `D${i + 1}`,
        type: "decision",
        label: `${r.product} ${r.release}: ${STATUS_LABEL[d.status]}`,
        href: relHref(r.productSlug, r.releaseId, "vulnerabilities"),
        facts: {
          vulnerability: r.vid,
          component: `${r.component}@${r.version}`,
          status: STATUS_LABEL[d.status],
          vex: d.vexStatus,
          justification: d.justification,
          statement: d.impactStatement ?? d.actionStatement,
          ticket: d.ticketUrl,
          decidedAt: d.createdAt.toISOString(),
        },
      };
    });
    return {
      intent: "decision_explanation",
      title: `Decision history for ${vuln}`,
      summary: records.length
        ? `${records.length} recorded decision(s) across ${new Set(rows.map((r) => r.releaseId)).size} release(s). Latest: ${records[0].facts.status} — ${records[0].facts.statement ?? "no statement"}.`
        : rows.length
          ? `${vuln} was found in ${rows.length} release(s) but no decision has been recorded yet.`
          : `${vuln} does not appear in any tracked release.`,
      records,
    };
  }

  // Affected releases for a vulnerability
  if (vuln) {
    const rows = await tx
      .select({
        vid: vulnerabilities.id,
        severity: vulnerabilities.severity,
        status: vulnerabilityOccurrences.status,
        component: components.name,
        version: componentVersions.version,
        fixed: vulnerabilityOccurrences.fixedVersions,
        releaseId: releases.id,
        release: releases.version,
        productSlug: products.slug,
        product: products.name,
      })
      .from(vulnerabilityOccurrences)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
      .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
      .innerJoin(products, eq(products.id, releases.productId))
      .where(sql`${vulnerabilities.id} = ${vuln} or ${vuln} = any(${vulnerabilities.aliases})`)
      .limit(200);
    const records: AssistantRecord[] = rows.map((r, i) => ({
      ref: `F${i + 1}`,
      type: "finding",
      label: `${r.product} ${r.release} — ${r.component}@${r.version}`,
      href: relHref(r.productSlug, r.releaseId, "vulnerabilities"),
      facts: { vulnerability: r.vid, severity: r.severity, status: STATUS_LABEL[r.status], fixedIn: r.fixed.join(", ") || null },
    }));
    const affected = rows.filter((r) => r.status !== "NOT_AFFECTED" && r.status !== "FIXED");
    return {
      intent: "affected_releases",
      title: `Releases containing ${vuln}`,
      summary: rows.length
        ? `${new Set(rows.map((r) => r.releaseId)).size} release(s) of ${new Set(rows.map((r) => r.product)).size} product(s) contain a component matched to ${vuln}; ${affected.length} occurrence(s) are not decided as not affected or fixed.`
        : `No tracked release contains a component matched to ${vuln} at its latest scan.`,
      records,
    };
  }

  // What changed between A and B
  const versions = q.match(VERSION) ?? [];
  if (versions.length >= 2 && /chang|diff|between|compare/.test(lower)) {
    const [a, b] = versions as [string, string];
    const cand = await tx
      .select({ id: releases.id, version: releases.version, productId: releases.productId, productSlug: products.slug, product: products.name })
      .from(releases)
      .innerJoin(products, eq(products.id, releases.productId))
      .where(or(eq(releases.version, a), eq(releases.version, b), eq(releases.version, `v${a.replace(/^v/, "")}`), eq(releases.version, `v${b.replace(/^v/, "")}`)));
    const norm = (v: string) => v.replace(/^v/, "");
    const pairProduct = [...new Set(cand.map((c) => c.productId))].find(
      (pid) => cand.some((c) => c.productId === pid && norm(c.version) === norm(a)) && cand.some((c) => c.productId === pid && norm(c.version) === norm(b)),
    );
    if (pairProduct) {
      const from = cand.find((c) => c.productId === pairProduct && norm(c.version) === norm(a))!;
      const to = cand.find((c) => c.productId === pairProduct && norm(c.version) === norm(b))!;
      const { diff } = await releaseDiff(tx, from.id, to.id);
      const records: AssistantRecord[] = [
        ...diff.components.added.slice(0, 20).map((c, i) => ({ ref: `C${i + 1}`, type: "component" as const, label: `+ ${c.name}@${c.version}`, href: `${base}/products/${to.productSlug}/diff?from=${from.id}&to=${to.id}`, facts: { change: "added" } })),
        ...diff.components.removed.slice(0, 20).map((c, i) => ({ ref: `R${i + 1}`, type: "component" as const, label: `− ${c.name}@${c.version}`, href: `${base}/products/${to.productSlug}/diff?from=${from.id}&to=${to.id}`, facts: { change: "removed" } })),
        ...diff.components.changed.slice(0, 20).map((c, i) => ({ ref: `U${i + 1}`, type: "component" as const, label: `${c.name} ${c.from.join(",")} → ${c.to.join(",")}`, href: `${base}/products/${to.productSlug}/diff?from=${from.id}&to=${to.id}`, facts: { change: "version" } })),
        ...diff.findings.introduced.slice(0, 20).map((f, i) => ({ ref: `N${i + 1}`, type: "finding" as const, label: `new ${f.vulnerabilityId} (${f.severity})`, href: relHref(to.productSlug, to.id, "vulnerabilities"), facts: { component: f.componentIdentity, status: f.status } })),
        ...diff.findings.resolved.slice(0, 20).map((f, i) => ({ ref: `X${i + 1}`, type: "finding" as const, label: `resolved ${f.vulnerabilityId}`, href: relHref(from.productSlug, from.id, "vulnerabilities"), facts: { component: f.componentIdentity } })),
      ];
      return {
        intent: "release_diff",
        title: `${to.product}: ${from.version} → ${to.version}`,
        summary: `${diff.components.added.length} component(s) added, ${diff.components.removed.length} removed, ${diff.components.changed.length} changed version; ${diff.findings.introduced.length} finding(s) introduced, ${diff.findings.resolved.length} resolved, ${diff.findings.statusChanged.length} decision change(s).`,
        records,
      };
    }
  }

  // Missing SBOM
  if (/sbom/.test(lower) && /missing|without|no\b|lack/.test(lower)) {
    const rows = await tx
      .select({ id: releases.id, version: releases.version, productSlug: products.slug, product: products.name, publishedAt: releases.publishedAt })
      .from(releases)
      .innerJoin(products, eq(products.id, releases.productId))
      .where(and(isNull(products.archivedAt), sql`not exists (select 1 from relaseal.sboms s where s.release_id = ${releases.id} and s.status = 'parsed')`))
      .limit(200);
    return {
      intent: "missing_sbom",
      title: "Releases without a parsed SBOM",
      summary: rows.length ? `${rows.length} release(s) have no parsed SBOM.` : "Every tracked release has a parsed SBOM.",
      records: sortReleases(rows).map((r, i) => ({ ref: `S${i + 1}`, type: "release", label: `${r.product} ${r.version}`, href: relHref(r.productSlug, r.id), facts: { published: r.publishedAt?.toISOString().slice(0, 10) ?? null } })),
    };
  }

  // Pending decisions
  if (/pending|awaiting|undecided|open finding|need.*(review|decision)|review required/.test(lower)) {
    const rows = await tx
      .select({ id: vulnerabilityOccurrences.id, vid: vulnerabilities.id, severity: vulnerabilities.severity, status: vulnerabilityOccurrences.status, component: components.name, version: componentVersions.version, releaseId: releases.id, release: releases.version, productSlug: products.slug, product: products.name })
      .from(vulnerabilityOccurrences)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
      .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
      .innerJoin(products, eq(products.id, releases.productId))
      .where(inArray(vulnerabilityOccurrences.status, ["OPEN", "UNDER_REVIEW"]))
      .limit(300);
    const rank: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
    rows.sort((x, y) => rank[x.severity] - rank[y.severity]);
    return {
      intent: "pending_decisions",
      title: "Findings awaiting a decision",
      summary: rows.length ? `${rows.length} finding(s) are open or under review (${rows.filter((r) => r.severity === "CRITICAL" || r.severity === "HIGH").length} critical/high).` : "No findings are awaiting a decision.",
      records: rows.slice(0, 100).map((r, i) => ({ ref: `P${i + 1}`, type: "finding", label: `${r.vid} in ${r.product} ${r.release}`, href: relHref(r.productSlug, r.releaseId, "vulnerabilities"), facts: { severity: r.severity, component: `${r.component}@${r.version}`, status: STATUS_LABEL[r.status] } })),
    };
  }

  // CRA requirements not assessed / incomplete evidence
  if (/requirement|cra|incomplete|not assessed|evidence/.test(lower) && /requirement|assess|incomplete|missing/.test(lower)) {
    const prods = await tx.select({ id: products.id, slug: products.slug, name: products.name }).from(products).where(isNull(products.archivedAt));
    const maps = prods.length ? await tx.select().from(requirementMappings).where(inArray(requirementMappings.productId, prods.map((p) => p.id))) : [];
    const recentIds = (await tx.select({ id: releases.id }).from(releases).orderBy(desc(releases.discoveredAt)).limit(20)).map((r) => r.id);
    const incomplete = (await releaseSummaries(tx, recentIds)).filter((r) => r.percent < 100);
    const records: AssistantRecord[] = [
      ...prods.map((p, i) => {
        const m = maps.filter((x) => x.productId === p.id);
        const done = m.filter((x) => x.status === "EVIDENCE_AVAILABLE" || x.status === "NOT_APPLICABLE_WITH_REASON").length;
        return { ref: `Q${i + 1}`, type: "requirement" as const, label: `${p.name}: requirement map`, href: `${base}/products/${p.slug}/compliance?status=NOT_ASSESSED`, facts: { assessedRows: m.length, evidenceAvailableOrNA: done, reviewRequired: m.filter((x) => x.status === "REVIEW_REQUIRED").length } };
      }),
      ...incomplete.map((r, i) => ({ ref: `E${i + 1}`, type: "release" as const, label: `${r.productName} ${r.version}: ${r.percent}% evidence`, href: relHref(r.productSlug, r.id), facts: { complete: r.complete, required: r.required } })),
    ];
    return {
      intent: "incomplete_evidence",
      title: "Incomplete evidence and unassessed requirements",
      summary: `${incomplete.length} recent release(s) below 100% evidence completeness; ${prods.length} product requirement map(s) listed with their assessed counts.`,
      records,
    };
  }

  // Component search (fallback when a term remains)
  const term = q
    .replace(/[?!.]/g, " ")
    .replace(/\b(which|what|releases?|contain(s|ing)?|include(s|d)?|uses?|with|ship(ped|s)?|package|component|library|the|a|an|of|do|does|have|has|our|we|in|any)\b/gi, " ")
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2)[0];
  if (term) {
    const rows = await releasesContainingComponent(tx, likeEscape(term), 200);
    if (rows.length)
      return {
        intent: "releases_containing_component",
        title: `Releases containing “${term}”`,
        summary: `${new Set(rows.map((r) => r.releaseId)).size} release(s) of ${new Set(rows.map((r) => r.productName)).size} product(s) ship a component matching “${term}” (latest parsed SBOMs).`,
        records: rows.map((r, i) => ({ ref: `K${i + 1}`, type: "component", label: `${r.productName} ${r.version} — ${r.component}@${r.componentVersion}`, href: relHref(r.productSlug, r.releaseId, `components&q=${encodeURIComponent(r.component)}`), facts: { purl: r.purl } })),
      };
  }

  // Release lookup by version
  if (versions[0]) {
    const rows = await tx
      .select({ id: releases.id, version: releases.version, productSlug: products.slug, product: products.name })
      .from(releases)
      .innerJoin(products, eq(products.id, releases.productId))
      .where(ilike(releases.version, `%${likeEscape(versions[0].replace(/^v/, ""))}%`))
      .limit(20);
    const s = await releaseSummaries(tx, rows.map((r) => r.id));
    if (s.length)
      return {
        intent: "release_lookup",
        title: `Releases matching ${versions[0]}`,
        summary: s.map((r) => `${r.productName} ${r.version}: ${r.percent}% evidence, ${r.pending} pending finding(s)`).join("; "),
        records: s.map((r, i) => ({ ref: `L${i + 1}`, type: "release", label: `${r.productName} ${r.version}`, href: relHref(r.productSlug, r.id), facts: { evidencePercent: r.percent, pendingFindings: r.pending, components: r.components } })),
      };
  }

  return {
    intent: "unknown",
    title: "No matching question pattern",
    summary: "Relaseal answers questions about vulnerabilities (by CVE/GHSA id), decisions, components, missing SBOMs, pending findings, release changes and requirement status. Try one of the examples.",
    records: [],
  };
}

