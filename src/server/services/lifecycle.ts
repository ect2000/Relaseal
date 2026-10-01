import "server-only";
import { sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { emitEvent } from "./events";
import { enqueue } from "../jobs/queue";
import { log } from "../log";
import { deadlines } from "../compliance/reporting";
import type { IncidentKindDb } from "../db/schema";

/** Emits support_period.expiring once per product and end date, 90 days ahead. */
export async function scheduleSupportExpiryEvents(days = 90) {
  const rows = (await systemDb().execute(sql`
    select distinct on (sp.product_id) sp.product_id, sp.organization_id, sp.support_end::text as support_end, p.name
    from relaseal.support_policies sp join relaseal.products p on p.id = sp.product_id
    order by sp.product_id, sp.created_at desc`)) as unknown as { product_id: string; organization_id: string; support_end: string; name: string }[];
  const horizon = new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
  const today = new Date().toISOString().slice(0, 10);
  for (const r of rows.filter((x) => x.support_end <= horizon && x.support_end >= today))
    await withOrg(r.organization_id, (tx) =>
      emitEvent(tx, r.organization_id, "support_period.expiring", { productId: r.product_id, product: r.name, supportEnd: r.support_end }, `eos:${r.product_id}:${r.support_end}`),
    );
}

/** Emits incident.deadline_approaching once per case and stage, `hours` before it is due. */
export async function scheduleDeadlineReminders(hours = 12) {
  const rows = (await systemDb().execute(sql`
    select i.id, i.organization_id, i.reference, i.kind, i.aware_at, i.corrective_measure_at, i.notification_submitted_at,
      array(select e.kind from relaseal.incident_events e where e.incident_id = i.id and e.kind like 'submitted_%') as submitted
    from relaseal.incidents i where i.status <> 'closed' and i.kind <> 'vulnerability_case'`)) as unknown as {
    id: string; organization_id: string; reference: string; kind: IncidentKindDb; aware_at: Date; corrective_measure_at: Date | null; notification_submitted_at: Date | null; submitted: string[];
  }[];
  const now = Date.now();
  let n = 0;
  for (const r of rows) {
    const ds = deadlines({ kind: r.kind, awareAt: new Date(r.aware_at), correctiveMeasureAt: r.corrective_measure_at && new Date(r.corrective_measure_at), notificationSubmittedAt: r.notification_submitted_at && new Date(r.notification_submitted_at) });
    for (const d of ds) {
      if (!d.due || r.submitted.includes(`submitted_${d.stage}`)) continue;
      const left = d.due.getTime() - now;
      if (left > hours * 3_600_000 || left < -24 * 3_600_000) continue;
      n++;
      await withOrg(r.organization_id, (tx) =>
        emitEvent(tx, r.organization_id, "incident.deadline_approaching", { incidentId: r.id, reference: r.reference, stage: d.title, reference_article: d.reference, due: d.due!.toISOString() }, `deadline:${r.id}:${d.stage}`),
      );
    }
  }
  return n;
}

/**
 * Polling fallback for repositories without webhooks: re-discovers releases every
 * `hours` (daily for unauthenticated public GitHub, which shares a small rate limit).
 */
export async function scheduleRepositorySyncs(hours = 6, limit = 100) {
  const rows = (await systemDb().execute(sql`
    select r.id, r.organization_id from relaseal.repositories r
    join relaseal.provider_connections c on c.id = r.connection_id
    where r.status = 'active' and c.status = 'active'
      and (r.last_synced_at is null
           or r.last_synced_at < now() - make_interval(hours => case when c.mode = 'public' then 24 else ${hours} end))
    order by r.last_synced_at nulls first limit ${limit}`)) as unknown as { id: string; organization_id: string }[];
  for (const r of rows)
    await withOrg(r.organization_id, (tx) => enqueue(tx, r.organization_id, "repository.sync", { repositoryId: r.id }, { dedupeKey: `sync:${r.id}` }));
  if (rows.length) log.info("repository_syncs.scheduled", { count: rows.length });
  return rows.length;
}
