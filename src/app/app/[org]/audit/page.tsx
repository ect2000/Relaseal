import Link from "next/link";
import { sql } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { auditPage } from "@/server/services/queries";
import { listMembers } from "@/server/services/orgs";
import { AuditTable } from "../products/[product]/releases/[release]/tabs";

export const metadata = { title: "Audit log" };

export default async function Audit({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ before?: string }> }) {
  const { org: slug } = await params;
  const { before } = await searchParams;
  const ctx = await requireOrg(slug);
  const n = Number(before);
  const cursor = Number.isSafeInteger(n) && n > 0 ? n : undefined;
  const { events, chain } = await withOrg(ctx.org.id, async (tx) => {
    const events = await auditPage(tx, { before: cursor, limit: 100 });
    const [chain] = await tx.execute<{ broken: number | null; total: number }>(
      sql`select relaseal.verify_audit_chain(${ctx.org.id}::uuid) as broken, (select count(*)::int from relaseal.audit_events) as total`,
    );
    return { events, chain };
  });
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Audit log</h1>
          <p className="rs-sub">Append-only, hash-chained record of every change in this organization.</p>
        </div>
        {chain.broken === null ? (
          <span className="rs-chip ok">Chain verified · {chain.total} events</span>
        ) : (
          <span className="rs-chip bad">Chain broken at event #{chain.broken}</span>
        )}
      </div>
      <section className="rs-card">
        <AuditTable events={events} members={members} />
        {events.length === 100 && (
          <div className="rs-pager">
            <Link className="rs-btn sm" href={`?before=${events[events.length - 1].id}`}>Older events</Link>
          </div>
        )}
      </section>
      <p className="rs-small rs-muted">
        Each event&apos;s hash covers the previous event&apos;s hash and its own content, so modifying or removing any event breaks verification. The
        database rejects updates and deletes for every role.
      </p>
    </div>
  );
}
