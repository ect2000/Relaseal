// Repository discovery and bulk import. A connection periodically lists every
// repository it can see; new ones wait for a one-click import (one product per
// repository by default) or are imported automatically when the connection opts in.
import "server-only";
import { and, desc, eq, inArray, notInArray, sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { discoveredRepositories, products, providerConnections, repositories } from "../db/schema";
import { enqueue } from "../jobs/queue";
import { ProviderError, type NormalizedRepository } from "../providers/types";
import { audit, ServiceError, systemActor, type Actor } from "./core";
import { createProduct } from "./products";
import { attachRepository, type ProviderFactory } from "./sync";
import { emitEvent } from "./events";
import { providerFor } from "./source";
import { log } from "../log";
import { matchesFilter, parseFilter } from "../domain/discovery-filter";

export { matchesFilter, parseFilter };

const DISCOVERY_LIMIT = 2000;
const DISCOVERABLE = ["token", "oauth", "github_app"] as const;

async function loadConnection(orgId: string, connectionId: string) {
  return withOrg(orgId, async (tx) => {
    const [c] = await tx
      .select()
      .from(providerConnections)
      .where(and(eq(providerConnections.id, connectionId), eq(providerConnections.status, "active"), inArray(providerConnections.mode, [...DISCOVERABLE])))
      .limit(1);
    if (!c) throw new ServiceError("Connection not found.", "not_found");
    return c;
  });
}

/** Lists the connection's repositories and records new ones. Returns counts. */
export async function discoverRepositories(orgId: string, connectionId: string, factory: ProviderFactory = providerFor) {
  const conn = await loadConnection(orgId, connectionId);
  const client = factory(conn);
  if (!client.listRepositories) return { seen: 0, added: 0, imported: 0 };
  let list: NormalizedRepository[];
  try {
    list = await client.listRepositories("", DISCOVERY_LIMIT);
  } catch (e) {
    const message = e instanceof ProviderError || e instanceof ServiceError ? e.message : "Repository discovery failed (logged).";
    await withOrg(orgId, (tx) => tx.update(providerConnections).set({ discoverError: message.slice(0, 300), lastDiscoveredAt: new Date() }).where(eq(providerConnections.id, conn.id)));
    if (e instanceof ProviderError && (e.status === 401 || e.status === 403))
      await withOrg(orgId, (tx) => tx.update(providerConnections).set({ lastError: message.slice(0, 300) }).where(eq(providerConnections.id, conn.id)));
    throw e;
  }
  const complete = list.length < DISCOVERY_LIMIT;
  const prefixes = parseFilter(conn.discoverFilter);
  const visible = list.filter((r) => r.externalId && matchesFilter(r.fullName, prefixes));

  const result = await withOrg(orgId, async (tx) => {
    const added: { id: string; fullName: string }[] = [];
    for (let i = 0; i < visible.length; i += 200) {
      const rows = await tx
        .insert(discoveredRepositories)
        .values(
          visible.slice(i, i + 200).map((r) => ({
            organizationId: orgId,
            connectionId: conn.id,
            provider: conn.provider,
            externalId: r.externalId,
            owner: r.owner.slice(0, 300),
            name: r.name.slice(0, 200),
            fullName: r.fullName.slice(0, 500),
            htmlUrl: r.htmlUrl || null,
            defaultBranch: r.defaultBranch,
            isPrivate: r.isPrivate,
          })),
        )
        .onConflictDoUpdate({
          target: [discoveredRepositories.connectionId, discoveredRepositories.externalId],
          set: {
            owner: sql`excluded.owner`,
            name: sql`excluded.name`,
            fullName: sql`excluded.full_name`,
            htmlUrl: sql`excluded.html_url`,
            defaultBranch: sql`excluded.default_branch`,
            isPrivate: sql`excluded.is_private`,
            lastSeenAt: sql`now()`,
            status: sql`case when ${discoveredRepositories.status} = 'gone' then 'pending' else ${discoveredRepositories.status} end`,
          },
        })
        .returning({ id: discoveredRepositories.id, fullName: discoveredRepositories.fullName, inserted: sql<boolean>`(xmax = 0)` });
      added.push(...rows.filter((r) => r.inserted));
    }
    // Repositories already tracked through this connection are imported, not pending.
    await tx.execute(sql`
      update relaseal.discovered_repositories d set status = 'imported', repository_id = r.id
      from relaseal.repositories r
      where d.connection_id = ${conn.id} and r.connection_id = d.connection_id and r.external_id = d.external_id
        and r.status = 'active' and d.status <> 'imported'`);
    if (complete)
      await tx
        .update(discoveredRepositories)
        .set({ status: "gone" })
        .where(and(eq(discoveredRepositories.connectionId, conn.id), eq(discoveredRepositories.status, "pending"), sql`${discoveredRepositories.lastSeenAt} < now()`));
    await tx.update(providerConnections).set({ lastDiscoveredAt: new Date(), discoverError: null }).where(eq(providerConnections.id, conn.id));
    const fresh = added.length
      ? await tx.select({ id: discoveredRepositories.id, fullName: discoveredRepositories.fullName }).from(discoveredRepositories).where(and(inArray(discoveredRepositories.id, added.map((a) => a.id)), eq(discoveredRepositories.status, "pending")))
      : [];
    if (fresh.length && !conn.autoImport)
      await emitEvent(tx, orgId, "repositories.discovered", {
        connectionId: conn.id,
        connection: conn.displayName,
        count: fresh.length,
        repositories: fresh.slice(0, 20).map((f) => f.fullName),
      });
    return { seen: visible.length, fresh };
  });

  let imported = 0;
  if (conn.autoImport && result.fresh.length) {
    const actor: Actor = { ...systemActor(orgId), kind: "provider" };
    imported = (await importRepositories(actor, result.fresh.map((f) => f.id))).imported;
  }
  if (result.fresh.length) log.info("repositories.discovered", { orgId, connectionId: conn.id, added: result.fresh.length, imported });
  return { seen: result.seen, added: result.fresh.length, imported };
}

/**
 * Imports discovered repositories: one new product per repository (named after the
 * repository), or all into an existing product when `productId` is given.
 */
export async function importRepositories(actor: Actor, ids: string[], target: { productId?: string | null } = {}) {
  const unique = [...new Set(ids)];
  if (!unique.length) throw new ServiceError("Select at least one repository.");
  if (unique.length > 500) throw new ServiceError("Import at most 500 repositories at a time.");
  const candidates = await withOrg(actor.orgId, (tx) =>
    tx
      .select({ id: discoveredRepositories.id, connectionId: discoveredRepositories.connectionId })
      .from(discoveredRepositories)
      .where(and(inArray(discoveredRepositories.id, unique), notInArray(discoveredRepositories.status, ["imported"]))),
  );
  const byConnection = new Map<string, string[]>();
  for (const c of candidates) byConnection.set(c.connectionId, [...(byConnection.get(c.connectionId) ?? []), c.id]);
  let imported = 0;
  const created: string[] = [];
  for (const [connectionId, rowIds] of byConnection) {
    const conn = await loadConnection(actor.orgId, connectionId);
    for (let i = 0; i < rowIds.length; i += 25) {
      const chunk = rowIds.slice(i, i + 25);
      await withOrg(actor.orgId, async (tx) => {
        if (target.productId) {
          const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, target.productId)).limit(1);
          if (!p) throw new ServiceError("Product not found.", "not_found");
        }
        const rows = await tx
          .select()
          .from(discoveredRepositories)
          .where(and(inArray(discoveredRepositories.id, chunk), eq(discoveredRepositories.connectionId, conn.id), notInArray(discoveredRepositories.status, ["imported"])));
        for (const d of rows) {
          let productId = target.productId ?? null;
          if (!productId) {
            // Same-named products get the namespaced name (e.g. two "api" repositories).
            const [clash] = await tx.select({ id: products.id }).from(products).where(sql`lower(${products.name}) = lower(${d.name})`).limit(1);
            const p = await createProduct(tx, actor, { name: (clash ? d.fullName : d.name).slice(0, 120), description: `Source repository: ${d.fullName}` });
            productId = p.id;
            created.push(p.slug);
          }
          await attachRepository(tx, actor, productId, conn, {
            provider: d.provider as NormalizedRepository["provider"],
            externalId: d.externalId,
            owner: d.owner,
            name: d.name,
            fullName: d.fullName,
            defaultBranch: d.defaultBranch,
            htmlUrl: d.htmlUrl ?? "",
            isPrivate: d.isPrivate,
          });
          imported++;
        }
      });
    }
    await withOrg(actor.orgId, (tx) => audit(tx, actor, "repositories.imported", "provider_connection", conn.id, { count: rowIds.length, target: target.productId ?? "new products" }));
  }
  return { imported, productsCreated: created.length };
}

/** Dismisses (or restores) discovered repositories. */
export async function setDiscoveredStatus(actor: Actor, ids: string[], status: "ignored" | "pending") {
  const unique = [...new Set(ids)].slice(0, 500);
  if (!unique.length) throw new ServiceError("Select at least one repository.");
  return withOrg(actor.orgId, async (tx) => {
    const rows = await tx
      .update(discoveredRepositories)
      .set({ status, decidedBy: actor.userId, decidedAt: new Date() })
      .where(and(inArray(discoveredRepositories.id, unique), inArray(discoveredRepositories.status, status === "ignored" ? ["pending", "gone"] : ["ignored"])))
      .returning({ id: discoveredRepositories.id });
    if (rows.length) await audit(tx, actor, status === "ignored" ? "repositories.ignored" : "repositories.restored", "organization", actor.orgId, { count: rows.length });
    return rows.length;
  });
}

export async function requestDiscovery(actor: Actor, connectionId: string) {
  const conn = await loadConnection(actor.orgId, connectionId);
  await withOrg(actor.orgId, (tx) => enqueue(tx, actor.orgId, "connection.discover", { connectionId: conn.id }, { dedupeKey: `discover:${conn.id}` }));
}

export async function updateDiscoverySettings(
  actor: Actor,
  connectionId: string,
  input: { autoDiscover: boolean; autoImport: boolean; manageWebhooks: boolean; discoverFilter: string },
) {
  const conn = await loadConnection(actor.orgId, connectionId);
  const filter = parseFilter(input.discoverFilter).join(", ") || null;
  const manageWebhooks = (conn.mode === "token" || conn.mode === "oauth") && input.manageWebhooks;
  await withOrg(actor.orgId, async (tx) => {
    await tx
      .update(providerConnections)
      .set({ autoDiscover: input.autoDiscover, autoImport: input.autoDiscover && input.autoImport, manageWebhooks, discoverFilter: filter })
      .where(eq(providerConnections.id, conn.id));
    await audit(tx, actor, "integration.settings_changed", "provider_connection", conn.id, { autoDiscover: input.autoDiscover, autoImport: input.autoImport, manageWebhooks, filter });
    if (manageWebhooks && !conn.manageWebhooks) {
      const repos = await tx.select({ id: repositories.id }).from(repositories).where(and(eq(repositories.connectionId, conn.id), eq(repositories.status, "active")));
      for (const r of repos) await enqueue(tx, actor.orgId, "repository.webhook", { repositoryId: r.id }, { dedupeKey: `hook:${r.id}` });
    }
    if (input.autoDiscover && (filter !== conn.discoverFilter || !conn.autoDiscover))
      await enqueue(tx, actor.orgId, "connection.discover", { connectionId: conn.id }, { dedupeKey: `discover:${conn.id}` });
  });
}

export interface DiscoveredRow {
  id: string;
  connectionId: string;
  fullName: string;
  htmlUrl: string | null;
  isPrivate: boolean;
  status: string;
  firstSeenAt: Date;
  productSlug: string | null;
  productName: string | null;
}

export async function listDiscovered(orgId: string, opts: { connectionId?: string | null; status?: string; q?: string; limit?: number } = {}): Promise<DiscoveredRow[]> {
  return withOrg(orgId, async (tx) => {
    const conds = [];
    if (opts.connectionId) conds.push(eq(discoveredRepositories.connectionId, opts.connectionId));
    if (opts.status && opts.status !== "all") conds.push(eq(discoveredRepositories.status, opts.status as "pending"));
    if (opts.q) conds.push(sql`${discoveredRepositories.fullName} ilike ${"%" + opts.q.replace(/[%_\\]/g, (c) => `\\${c}`) + "%"}`);
    return tx
      .select({
        id: discoveredRepositories.id,
        connectionId: discoveredRepositories.connectionId,
        fullName: discoveredRepositories.fullName,
        htmlUrl: discoveredRepositories.htmlUrl,
        isPrivate: discoveredRepositories.isPrivate,
        status: discoveredRepositories.status,
        firstSeenAt: discoveredRepositories.firstSeenAt,
        productSlug: products.slug,
        productName: products.name,
      })
      .from(discoveredRepositories)
      .leftJoin(repositories, eq(repositories.id, discoveredRepositories.repositoryId))
      .leftJoin(products, eq(products.id, repositories.productId))
      .where(conds.length ? and(...conds) : undefined)
      .orderBy(desc(discoveredRepositories.firstSeenAt), discoveredRepositories.fullName)
      .limit(Math.min(opts.limit ?? 1000, 2000));
  });
}

/** Pending repositories per connection (for badges and banners). */
export async function pendingCounts(orgId: string): Promise<Map<string, number>> {
  const rows = await withOrg(orgId, (tx) =>
    tx
      .select({ connectionId: discoveredRepositories.connectionId, n: sql<number>`count(*)::int` })
      .from(discoveredRepositories)
      .innerJoin(providerConnections, eq(providerConnections.id, discoveredRepositories.connectionId))
      .where(and(eq(discoveredRepositories.status, "pending"), eq(providerConnections.status, "active")))
      .groupBy(discoveredRepositories.connectionId),
  );
  return new Map(rows.map((r) => [r.connectionId, r.n]));
}

/** Cron: queue discovery for connections not listed for `hours`. */
export async function scheduleDiscovery(hours = 6, limit = 100) {
  const rows = (await systemDb().execute(sql`
    select id, organization_id from relaseal.provider_connections
    where status = 'active' and auto_discover and mode in ('token','oauth','github_app')
      and (last_discovered_at is null or last_discovered_at < now() - make_interval(hours => ${hours}))
    order by last_discovered_at nulls first limit ${limit}`)) as unknown as { id: string; organization_id: string }[];
  for (const r of rows)
    await withOrg(r.organization_id, (tx) => enqueue(tx, r.organization_id, "connection.discover", { connectionId: r.id }, { dedupeKey: `discover:${r.id}` }));
  return rows.length;
}

/**
 * Runs discovery right away (e.g. just after connecting) so the import list is
 * ready; falls back to a background job when it takes longer than `budgetMs`.
 */
export async function discoverNow(orgId: string, connectionId: string, budgetMs = 20_000) {
  const run = discoverRepositories(orgId, connectionId).then(
    (r) => ({ done: true as const, ...r }),
    (e: unknown) => ({ done: false as const, error: e instanceof Error ? e.message : String(e) }),
  );
  const timeout = new Promise<{ done: false; error: null }>((r) => setTimeout(() => r({ done: false, error: null }), budgetMs).unref?.());
  const out = await Promise.race([run, timeout]);
  if (!out.done && out.error === null)
    await withOrg(orgId, (tx) => enqueue(tx, orgId, "connection.discover", { connectionId }, { dedupeKey: `discover:${connectionId}` })).catch(() => {});
  return out;
}
