import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { listIncidents } from "@/server/services/incidents";
import { sql } from "drizzle-orm";
import { incidents } from "@/server/db/schema";
import { Pager, pageOf } from "@/components/app/pager";
import { SRP_PORTAL } from "@/server/compliance/reporting";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { Deadline } from "./deadline";
import { createIncidentAction } from "../compliance-actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Incidents" };

const KIND: Record<string, string> = {
  actively_exploited_vulnerability: "Actively exploited vulnerability",
  severe_incident: "Severe incident",
  vulnerability_case: "Vulnerability case",
};

export default async function Incidents({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ page?: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const page = pageOf((await searchParams).page);
  const ctx = await requireOrg(slug);
  const { list, total } = await withOrg(ctx.org.id, async (tx) => ({ list: await listIncidents(tx, { page, pageSize: 50 }), total: (await tx.select({ n: sql<number>`count(*)::int` }).from(incidents))[0].n }));
  const now = new Date();
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Incidents &amp; reporting")}</h1>
          <p className="rs-sub">
            Article 14 workflows: affected releases from the evidence graph, deadlines from awareness, report drafts for human approval. Submission
            happens in the <a className="rs-link" href={SRP_PORTAL} target="_blank" rel="noreferrer noopener">{t("ENISA Single Reporting Platform")}</a>.
          </p>
        </div>
      </div>
      <div className="rs-grid side">
        <section className="rs-card" aria-labelledby="cases">
          <header><h2 id="cases">{t("Cases")}</h2></header>
          {list.length === 0 ? (
            <div className="rs-empty"><strong>{t("No cases")}</strong>{t("Open a case when you become aware of an actively exploited vulnerability or a severe incident.")}</div>
          ) : (
            <table className="rs-table stack">
              <thead><tr><th>{t("Case")}</th><th>{t("Type")}</th><th>{t("Aware")}</th><th>{t("Next deadline")}</th><th>{t("Status")}</th></tr></thead>
              <tbody>
                {list.map((i) => {
                  const next = i.status === "closed" ? null : i.deadlines.find((d) => d.due && d.due > now) ?? i.deadlines.find((d) => d.due);
                  return (
                    <tr key={i.id}>
                      <td data-label={t("Case")}><Link className="rs-link" href={`/app/${slug}/incidents/${i.id}`}>{i.reference}</Link><div className="rs-small">{i.title}</div></td>
                      <td data-label={t("Type")} className="rs-small">{KIND[i.kind]}</td>
                      <td data-label={t("Aware")}><When date={i.awareAt} time /></td>
                      <td data-label={t("Next deadline")}>{next?.due ? <Deadline title={next.title} due={next.due.toISOString()} /> : <span className="rs-muted">—</span>}</td>
                      <td data-label={t("Status")}><span className={`rs-chip ${i.status === "closed" ? "" : "warn"}`}>{i.status}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          <Pager base={`/app/${slug}/incidents`} params={{}} page={page} pageSize={50} total={total} />
        </section>

        {can(ctx.role, "framework.manage") && (
          <section className="rs-card" aria-labelledby="new">
            <header><h2 id="new">{t("Open a case")}</h2></header>
            <div className="rs-body">
              <ActionForm action={createIncidentAction.bind(null, slug)}>
                <label className="rs-field"><span>{t("Type")}</span>
                  <select className="rs-select" name="kind" defaultValue="actively_exploited_vulnerability">
                    {Object.entries(KIND).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                  </select>
                  <small>{t("Severity criteria for incidents: Art 14(5). Vulnerability cases have no reporting deadlines.")}</small>
                </label>
                <label className="rs-field"><span>{t("Title")}</span><input className="rs-input" name="title" required minLength={3} maxLength={200} /></label>
                <label className="rs-field"><span>{t("Became aware at (your local time)")}</span><input className="rs-input" type="datetime-local" name="awareAt" required /></label>
                <label className="rs-field"><span>{t("Vulnerability ID (optional)")}</span><input className="rs-input rs-mono" name="vulnerabilityId" placeholder="CVE-… or GHSA-…" /><small>{t("Affected releases are linked automatically from your findings.")}</small></label>
                <label className="rs-field"><span>{t("Summary")}</span><textarea className="rs-textarea" name="summary" /></label>
                <div className="rs-row"><SubmitButton pendingLabel={t("Opening…")}>{t("Open case")}</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
