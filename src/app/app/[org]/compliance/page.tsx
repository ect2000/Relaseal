import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { orgCompliance } from "@/server/services/compliance";
import { MAPPING_STATUSES, MAPPING_STATUS_LABEL } from "@/server/compliance/types";
import { CRA } from "@/server/compliance/cra";
import { Bar } from "@/components/app/bits";

export const metadata = { title: "Compliance" };

export default async function OrgCompliance({ params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const rows = await withOrg(ctx.org.id, (tx) => orgCompliance(tx));
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Compliance</h1>
          <p className="rs-sub">
            Requirement workflow per product for {CRA.name} ({CRA.version}). Evidence collected once is reused across requirements and, later, other
            frameworks. These are workflow statuses, not a legal compliance assessment.
          </p>
        </div>
      </div>
      <section className="rs-card">
        {rows.length === 0 ? (
          <div className="rs-empty">No products yet.</div>
        ) : (
          <table className="rs-table stack">
            <thead>
              <tr>
                <th>Product</th>
                {MAPPING_STATUSES.map((s) => <th key={s} className="num">{MAPPING_STATUS_LABEL[s]}</th>)}
                <th>Progress</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const done = (r.counts.EVIDENCE_AVAILABLE ?? 0) + (r.counts.NOT_APPLICABLE_WITH_REASON ?? 0);
                const pct = Math.floor((done / r.total) * 100);
                return (
                  <tr key={r.id}>
                    <td data-label="Product"><Link className="rs-link" href={`/app/${slug}/products/${r.slug}/compliance`}>{r.name}</Link></td>
                    {MAPPING_STATUSES.map((s) => <td key={s} data-label={MAPPING_STATUS_LABEL[s]} className="num">{r.counts[s] ?? 0}</td>)}
                    <td data-label="Progress"><span className="rs-row" style={{ gap: 8 }}><Bar percent={pct} /><span className="rs-mono" title="Evidence available or not applicable with reason">{pct}%</span></span></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
      <p className="rs-small rs-muted">Progress = requirements marked “evidence available” or “not applicable (with reason)” ÷ {rows[0]?.total ?? 0} catalogued requirements.</p>
    </div>
  );
}
