// Issue-tracker integration: one Jira or Linear connection per organization; issues for
// findings, risks and incidents; status sync and optional auto-creation for new
// CRITICAL/HIGH findings.
import "server-only";
import { and, desc, eq, inArray, isNull, lt, or, sql } from "drizzle-orm";
import { systemDb, withOrg, type Tx } from "../db/client";
import {
  componentVersions,
  components,
  incidents,
  issueLinks,
  products,
  releases,
  riskRevisions,
  risks,
  trackerConnections,
  vulnerabilities,
  vulnerabilityOccurrences,
} from "../db/schema";
import { appSecret } from "../env";
import { open, seal } from "../crypto";
import { createSafeFetch, validateBaseUrl } from "../net/safe";
import { JiraClient, LinearClient, type TrackerClient } from "../providers/trackers";
import { ProviderError } from "../providers/types";
import type { Fetch } from "../providers/github/provider";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, systemActor, type Actor } from "./core";
import { log } from "../log";

export type EntityType = "vulnerability_occurrence" | "risk" | "incident";

export function trackerClient(conn: { provider: "jira" | "linear"; baseUrl: string | null; projectKey: string | null; credentialsEnc: string }, fetchImpl?: Fetch): TrackerClient {
  const cred = open(conn.credentialsEnc, appSecret());
  if (conn.provider === "jira") return new JiraClient(conn.baseUrl ?? "", cred, conn.projectKey ?? "", fetchImpl ?? createSafeFetch());
  return new LinearClient(cred, conn.projectKey ?? "", fetchImpl ?? fetch);
}

export async function getTracker(tx: Tx) {
  const [c] = await tx
    .select({ provider: trackerConnections.provider, baseUrl: trackerConnections.baseUrl, projectKey: trackerConnections.projectKey, autoCreateSeverity: trackerConnections.autoCreateSeverity, updatedAt: trackerConnections.updatedAt })
    .from(trackerConnections)
    .limit(1);
  return c ?? null;
}

export async function saveTracker(
  tx: Tx,
  actor: Actor,
  input: { provider: string; baseUrl?: string; projectKey: string; credential?: string; autoCreateSeverity?: string },
  fetchImpl?: Fetch,
) {
  const provider = input.provider === "linear" ? "linear" : "jira";
  const projectKey = input.projectKey.trim().slice(0, 100);
  if (!/^[A-Za-z][A-Za-z0-9_]{0,30}(\/[A-Za-z0-9 _-]{1,60})?$/.test(projectKey)) throw new ServiceError(provider === "jira" ? "Enter the Jira project key, optionally with an issue type: SEC or SEC/Bug." : "Enter the Linear team key, e.g. SEC.");
  let baseUrl: string | null = null;
  if (provider === "jira") {
    try {
      const u = validateBaseUrl(input.baseUrl ?? "");
      baseUrl = `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
    } catch (e) {
      throw new ServiceError(e instanceof Error ? e.message : "Enter the Jira URL.");
    }
  }
  const [existing] = await tx.select().from(trackerConnections).limit(1);
  const credential = input.credential?.trim() || (existing && existing.provider === provider ? open(existing.credentialsEnc, appSecret()) : "");
  if (!credential) throw new ServiceError(provider === "jira" ? "Enter email:API token (Jira Cloud) or a personal access token (Data Center)." : "Enter a Linear API key.");
  const sev = (["CRITICAL", "HIGH"] as const).find((s) => s === input.autoCreateSeverity) ?? null;
  const conn = { provider, baseUrl, projectKey, credentialsEnc: seal(credential, appSecret()) } as const;
  let account: string | null;
  try {
    account = (await trackerClient(conn, fetchImpl).verify()).account;
  } catch (e) {
    if (e instanceof ProviderError) throw new ServiceError(`Could not connect: ${e.message}`);
    throw e;
  }
  const values = { ...conn, autoCreateSeverity: sev, updatedBy: actor.userId, updatedAt: new Date() };
  await tx.insert(trackerConnections).values({ organizationId: actor.orgId, ...values }).onConflictDoUpdate({ target: trackerConnections.organizationId, set: values });
  await audit(tx, actor, "tracker.connected", "organization", actor.orgId, { provider, projectKey, account, autoCreate: sev });
  return { account };
}

export async function removeTracker(tx: Tx, actor: Actor) {
  const rows = await tx.delete(trackerConnections).returning({ provider: trackerConnections.provider });
  if (rows.length) await audit(tx, actor, "tracker.disconnected", "organization", actor.orgId, { provider: rows[0].provider });
}

export async function issueLinksFor(tx: Tx, entityType: EntityType, ids: string[]) {
  if (!ids.length) return new Map<string, typeof issueLinks.$inferSelect>();
  const rows = await tx.select().from(issueLinks).where(and(eq(issueLinks.entityType, entityType), inArray(issueLinks.entityId, ids)));
  return new Map(rows.map((r) => [r.entityId, r]));
}

async function describe(tx: Tx, orgSlug: string, entityType: EntityType, id: string) {
  const base = `${siteUrl()}/app/${orgSlug}`;
  if (entityType === "vulnerability_occurrence") {
    const [o] = await tx
      .select({ vuln: vulnerabilities.id, aliases: vulnerabilities.aliases, summary: vulnerabilities.summary, severity: vulnerabilities.severity, component: components.name, version: componentVersions.version, fixed: vulnerabilityOccurrences.fixedVersions, release: releases.version, releaseId: releases.id, product: products.name, productSlug: products.slug })
      .from(vulnerabilityOccurrences)
      .innerJoin(vulnerabilities, eq(vulnerabilities.id, vulnerabilityOccurrences.vulnerabilityId))
      .innerJoin(componentVersions, eq(componentVersions.id, vulnerabilityOccurrences.componentVersionId))
      .innerJoin(components, eq(components.id, componentVersions.componentId))
      .innerJoin(releases, eq(releases.id, vulnerabilityOccurrences.releaseId))
      .innerJoin(products, eq(products.id, releases.productId))
      .where(eq(vulnerabilityOccurrences.id, id))
      .limit(1);
    if (!o) throw new ServiceError("Finding not found.", "not_found");
    const cve = [o.vuln, ...o.aliases].find((x) => x.startsWith("CVE-")) ?? o.vuln;
    return {
      title: `[${o.severity}] ${cve} in ${o.component}@${o.version} (${o.product} ${o.release})`,
      description: [o.summary ?? "", "", `Product: ${o.product} ${o.release}`, `Component: ${o.component}@${o.version}`, `Severity: ${o.severity}`, o.fixed.length ? `Fixed in: ${o.fixed.join(", ")}` : "", `Identifiers: ${[o.vuln, ...o.aliases].join(", ")}`, "", `Record the decision (affected / not affected / fixed) in Relaseal: ${base}/products/${o.productSlug}/releases/${o.releaseId}?tab=vulnerabilities`].filter((l) => l !== undefined).join("\n"),
      labels: ["relaseal", "security", o.severity.toLowerCase()],
    };
  }
  if (entityType === "risk") {
    const [r] = await tx
      .select({ key: risks.key, content: riskRevisions.content, product: products.name, productSlug: products.slug })
      .from(risks)
      .innerJoin(riskRevisions, and(eq(riskRevisions.riskId, risks.id), eq(riskRevisions.revision, risks.currentRevision)))
      .innerJoin(products, eq(products.id, risks.productId))
      .where(eq(risks.id, id))
      .limit(1);
    if (!r) throw new ServiceError("Risk not found.", "not_found");
    const c = r.content as Record<string, string>;
    return {
      title: `[Risk ${r.key}] ${c.title ?? ""} (${r.product})`,
      description: [`Scenario: ${c.scenario ?? ""}`, `Mitigation: ${c.mitigation ?? ""}`, `Treatment: ${c.treatment ?? ""}`, "", `Risk register: ${base}/products/${r.productSlug}/risks`].join("\n"),
      labels: ["relaseal", "risk"],
    };
  }
  const [i] = await tx.select().from(incidents).where(eq(incidents.id, id)).limit(1);
  if (!i) throw new ServiceError("Case not found.", "not_found");
  return {
    title: `[${i.reference}] ${i.title}`,
    description: [i.summary, "", `Type: ${i.kind.replace(/_/g, " ")}`, `Awareness: ${i.awareAt.toISOString()}`, i.kind !== "vulnerability_case" ? "Article 14 deadlines apply (24 h / 72 h / final report)." : "", "", `Case: ${base}/incidents/${i.id}`].join("\n"),
    labels: ["relaseal", "incident"],
  };
}

/** Creates (or returns the existing) issue for a finding, risk or incident. */
export async function createIssueFor(actor: Actor, orgSlug: string, entityType: EntityType, entityId: string, fetchImpl?: Fetch) {
  const { conn, existing, content } = await withOrg(actor.orgId, async (tx) => {
    const [c] = await tx.select().from(trackerConnections).limit(1);
    if (!c) throw new ServiceError("Connect Jira or Linear in Settings first.");
    const [e] = await tx.select().from(issueLinks).where(and(eq(issueLinks.entityType, entityType), eq(issueLinks.entityId, entityId), eq(issueLinks.provider, c.provider))).limit(1);
    return { conn: c, existing: e ?? null, content: e ? null : await describe(tx, orgSlug, entityType, entityId) };
  });
  if (existing) return existing;
  let issue;
  try {
    issue = await trackerClient(conn, fetchImpl).createIssue(content!);
  } catch (e) {
    if (e instanceof ProviderError) throw new ServiceError(`The issue could not be created: ${e.message}`, "unavailable");
    throw e;
  }
  return withOrg(actor.orgId, async (tx) => {
    const [row] = await tx
      .insert(issueLinks)
      .values({ organizationId: actor.orgId, entityType, entityId, provider: conn.provider, issueKey: issue.key, issueId: issue.id, url: issue.url, status: issue.status, statusCategory: issue.category, syncedAt: new Date(), createdBy: actor.userId })
      .onConflictDoNothing()
      .returning();
    if (row) await audit(tx, actor, "tracker.issue_created", entityType, entityId, { provider: conn.provider, key: issue.key });
    return row ?? (await tx.select().from(issueLinks).where(and(eq(issueLinks.entityType, entityType), eq(issueLinks.entityId, entityId))).limit(1))[0];
  });
}

/** Cron: refreshes the status of linked issues not synced for an hour. */
export async function syncIssueStatuses(limit = 100, fetchImpl?: Fetch) {
  const stale = await systemDb()
    .select({ link: issueLinks, conn: trackerConnections })
    .from(issueLinks)
    .innerJoin(trackerConnections, and(eq(trackerConnections.organizationId, issueLinks.organizationId), eq(trackerConnections.provider, issueLinks.provider)))
    .where(and(or(isNull(issueLinks.syncedAt), lt(issueLinks.syncedAt, new Date(Date.now() - 3600_000))), sql`coalesce(${issueLinks.statusCategory}, '') <> 'done'`))
    .orderBy(issueLinks.syncedAt)
    .limit(limit);
  let n = 0;
  for (const { link, conn } of stale) {
    try {
      const i = await trackerClient(conn, fetchImpl).getIssue(link.issueId);
      await withOrg(link.organizationId, (tx) =>
        tx.update(issueLinks).set({ status: i?.status ?? "deleted", statusCategory: i?.category ?? "done", syncedAt: new Date() }).where(eq(issueLinks.id, link.id)),
      );
      n++;
    } catch (e) {
      log.warn("tracker.sync_failed", { linkId: link.id, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return n;
}

/** Cron: issues for new CRITICAL (or HIGH) findings that still need a decision. */
export async function autoCreateIssues(limit = 20, fetchImpl?: Fetch) {
  const rows = (await systemDb().execute(sql`
    select o.id, o.organization_id, org.slug
    from relaseal.vulnerability_occurrences o
    join relaseal.vulnerabilities v on v.id = o.vulnerability_id
    join relaseal.tracker_connections t on t.organization_id = o.organization_id and t.auto_create_severity is not null
    join relaseal.organizations org on org.id = o.organization_id
    where o.status in ('OPEN','UNDER_REVIEW')
      and o.first_detected_at > t.updated_at
      and (v.severity = 'CRITICAL' or (t.auto_create_severity = 'HIGH' and v.severity = 'HIGH'))
      and not exists (select 1 from relaseal.issue_links l where l.entity_type = 'vulnerability_occurrence' and l.entity_id = o.id)
    order by o.first_detected_at limit ${limit}`)) as unknown as { id: string; organization_id: string; slug: string }[];
  let n = 0;
  for (const r of rows) {
    try {
      await createIssueFor({ ...systemActor(r.organization_id), kind: "system" }, r.slug, "vulnerability_occurrence", r.id, fetchImpl);
      n++;
    } catch (e) {
      log.warn("tracker.autocreate_failed", { occurrenceId: r.id, error: e instanceof Error ? e.message : String(e) });
    }
  }
  return n;
}

export async function recentIssueLinks(tx: Tx, limit = 20) {
  return tx.select().from(issueLinks).orderBy(desc(issueLinks.createdAt)).limit(limit);
}
