import "server-only";
import { sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { emitEvent } from "./events";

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
