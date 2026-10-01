import Link from "next/link";
import { notFound } from "next/navigation";
import { desc, eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { advisoryRevisions, securityAdvisories } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { buildAdvisoryDocument } from "@/server/services/advisories";
import { listMembers } from "@/server/services/orgs";
import { siteUrl } from "@/lib/site";
import { csafFileName } from "@/server/compliance/csaf";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { publishAdvisoryAction } from "../../cra-actions";

export const metadata = { title: "Security advisory" };

type J = Record<string, unknown>;

export default async function Advisory({ params }: { params: Promise<{ org: string; advisory: string }> }) {
  const { org: slug, advisory: id } = await params;
  if (!/^[0-9a-f-]{36}$/i.test(id)) notFound();
  const ctx = await requireOrg(slug);
  const data = await withOrg(ctx.org.id, async (tx) => {
    const [a] = await tx.select().from(securityAdvisories).where(eq(securityAdvisories.id, id));
    if (!a) return null;
    const revisions = await tx.select().from(advisoryRevisions).where(eq(advisoryRevisions.advisoryId, id)).orderBy(desc(advisoryRevisions.version));
    const preview = await buildAdvisoryDocument(tx, id, { version: a.version + 1, status: "final", changeSummary: "Preview" });
    return { a, revisions, preview };
  });
  if (!data) notFound();
  const { a, revisions, preview } = data;
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const vulns = (preview.doc.vulnerabilities as J[]) ?? [];
  const names = new Map<string, string>();
  const walk = (b: J[]) => b.forEach((x) => { const p = x.product as J | undefined; if (p) names.set(String(p.product_id), String(p.name)); walk((x.branches as J[]) ?? []); });
  walk((((preview.doc.product_tree as J).branches) as J[]) ?? []);
  const label = (ids: string[] | undefined) => (ids ?? []).map((i) => names.get(i) ?? i).join(", ");
  const publicUrl = a.published && a.tlp === "WHITE" ? `${siteUrl()}/trust/${slug}/csaf/white/${new Date(a.initialReleaseDate ?? a.createdAt).getUTCFullYear()}/${csafFileName(a.trackingId)}` : null;
  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/advisories`}>Advisories</Link><span aria-hidden>/</span><span aria-current="page">{a.trackingId}</span></nav>
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{a.title}</h1>
          <p className="rs-sub"><span className="rs-mono">{a.trackingId}</span> · TLP:{a.tlp} · {a.published ? `${a.status}, version ${a.version}` : "not published"}</p>
        </div>
        {publicUrl && <a className="rs-btn" href={publicUrl} target="_blank" rel="noreferrer">Public CSAF ↗</a>}
      </div>
      <div className="rs-grid side">
        <section className="rs-card" aria-labelledby="pv">
          <header><h2 id="pv">Current content (from your decisions)</h2><span className="rs-small rs-muted">regenerated on every publication</span></header>
          <table className="rs-table stack">
            <thead><tr><th>Vulnerability</th><th>Affected</th><th>Fixed</th><th>Not affected</th><th>Under investigation</th></tr></thead>
            <tbody>
              {vulns.map((v, i) => {
                const st = (v.product_status ?? {}) as Record<string, string[]>;
                return (
                  <tr key={i}>
                    <td data-label="Vulnerability" className="rs-mono">{String(v.cve ?? ((v.ids as J[])?.[0]?.text ?? ""))}</td>
                    <td data-label="Affected" className="rs-small">{label(st.known_affected) || "—"}</td>
                    <td data-label="Fixed" className="rs-small">{label(st.fixed) || "—"}</td>
                    <td data-label="Not affected" className="rs-small">{label(st.known_not_affected) || "—"}</td>
                    <td data-label="Under investigation" className="rs-small">{label(st.under_investigation) || "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {preview.errors.length > 0 && (
            <div className="rs-body"><p className="rs-alert warn" style={{ margin: 0 }}>Not publishable yet: {preview.errors.join("; ")}</p></div>
          )}
          <details className="rs-body">
            <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>CSAF JSON preview</summary>
            <pre className="rs-small rs-mono" style={{ whiteSpace: "pre-wrap", maxHeight: 420, overflow: "auto" }}>{JSON.stringify(preview.doc, null, 2)}</pre>
          </details>
        </section>
        <div className="rs-stack">
          {can(ctx.role, "framework.approve") && (
            <section className="rs-card pad">
              <h2 className="rs-h2">Publish</h2>
              <ActionForm action={publishAdvisoryAction.bind(null, slug, a.id)}>
                <label className="rs-field"><span>Status</span>
                  <select className="rs-select" name="status" defaultValue="final">
                    <option value="final">Final</option>
                    {a.status !== "final" && <option value="interim">Interim (investigation ongoing)</option>}
                  </select>
                </label>
                <label className="rs-field"><span>What changed</span><input className="rs-input" name="changeSummary" maxLength={1000} placeholder={a.version ? "Fixed release added" : "Initial version"} /></label>
                <div className="rs-row"><SubmitButton className="rs-btn primary" pendingLabel="Publishing…">{a.version ? `Publish version ${a.version + 1}` : "Publish"}</SubmitButton></div>
              </ActionForm>
              <p className="rs-small rs-muted">Each publication is an immutable revision with a digest. TLP:WHITE advisories are listed publicly.</p>
            </section>
          )}
          <section className="rs-card pad">
            <h2 className="rs-h2">Revisions</h2>
            {revisions.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>Not published yet.</p>}
            <ul className="rs-small" style={{ margin: 0, paddingLeft: 18 }}>
              {revisions.map((r) => (
                <li key={r.id}>
                  <a className="rs-link" href={`/app/${slug}/advisories/${a.id}/csaf?version=${r.version}`}>v{r.version}</a> · <When date={r.createdAt} /> · {members.get(r.actorUserId) ?? "former member"}
                  {r.changeSummary && ` · ${r.changeSummary}`}
                  <div className="rs-mono rs-muted rs-break">{r.digest}</div>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>
    </div>
  );
}
