import Link from "next/link";
import { desc, eq, sql } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products, releases, securityAdvisories, vulnerabilityOccurrences } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { siteUrl } from "@/lib/site";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { createAdvisoryAction } from "../cra-actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Security advisories" };

export default async function Advisories({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ vuln?: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const { vuln } = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "framework.manage");
  const data = await withOrg(ctx.org.id, async (tx) => ({
    list: await tx.select().from(securityAdvisories).orderBy(desc(securityAdvisories.createdAt)),
    rels: await tx
      .select({ id: releases.id, version: releases.version, product: products.name, hits: sql<number>`(select count(*)::int from relaseal.vulnerability_occurrences o where o.release_id = ${releases.id} and (${vuln ?? ""} = '' or o.vulnerability_id = ${vuln ?? ""}))` })
      .from(releases)
      .innerJoin(products, eq(products.id, releases.productId))
      .orderBy(products.name, desc(releases.discoveredAt))
      .limit(300),
    recentVulns: await tx
      .selectDistinct({ id: vulnerabilityOccurrences.vulnerabilityId })
      .from(vulnerabilityOccurrences)
      .where(sql`${vulnerabilityOccurrences.status} in ('AFFECTED','FIXED','NOT_AFFECTED','ACCEPTED_RISK')`)
      .limit(30),
  }));
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Security advisories")}</h1>
          <p className="rs-sub">
            CSAF 2.0 advisories generated from your vulnerability decisions. Published advisories (TLP:WHITE) appear on your public page and in a CSAF
            provider directory: <span className="rs-mono rs-break">{siteUrl()}/trust/{slug}/csaf/provider-metadata.json</span>
          </p>
        </div>
        <Link className="rs-btn" href={`/app/${slug}/disclosure`}>{t("Disclosure policy")}</Link>
      </div>
      <div className="rs-grid side">
        <section className="rs-card">
          <table className="rs-table stack">
            <thead><tr><th>{t("Advisory")}</th><th>{t("Status")}</th><th>{t("Version")}</th><th>{t("Updated")}</th></tr></thead>
            <tbody>
              {data.list.map((a) => (
                <tr key={a.id}>
                  <td data-label={t("Advisory")}><Link className="rs-link" href={`/app/${slug}/advisories/${a.id}`}>{a.title}</Link><div className="rs-mono rs-small rs-muted">{a.trackingId} · {a.vulnerabilityIds.join(", ")}</div></td>
                  <td data-label={t("Status")}><span className={`rs-chip ${a.published ? "ok" : ""}`}>{a.published ? a.status : "draft"}</span> {a.tlp !== "WHITE" && <span className="rs-chip warn">TLP:{a.tlp}</span>}</td>
                  <td data-label={t("Version")}>{a.version || "—"}</td>
                  <td data-label={t("Updated")}><When date={a.currentReleaseDate ?? a.createdAt} /></td>
                </tr>
              ))}
              {!data.list.length && <tr><td colSpan={4} className="rs-muted">{t("No advisories yet.")}</td></tr>}
            </tbody>
          </table>
        </section>
        {manage && (
          <section className="rs-card">
            <header><h2>{t("New advisory")}</h2></header>
            <div className="rs-body">
              <ActionForm action={createAdvisoryAction.bind(null, slug)}>
                <label className="rs-field"><span>{t("Title")}</span><input className="rs-input" name="title" required minLength={3} maxLength={200} placeholder="Remote code execution in log handling" /></label>
                <label className="rs-field">
                  <span>{t("Vulnerabilities (CVE, GHSA or OSV ids, comma separated)")}</span>
                  <input className="rs-input rs-mono" name="vulnerabilities" required defaultValue={vuln ?? ""} placeholder="CVE-2021-44228" />
                  {data.recentVulns.length > 0 && <small>With decisions: {data.recentVulns.map((v) => v.id).slice(0, 12).join(", ")}</small>}
                </label>
                <fieldset className="rs-field" style={{ border: 0, padding: 0, margin: 0 }}>
                  <legend className="rs-small" style={{ marginBottom: 6 }}>{t("Releases covered (affected, fixed and unaffected ones)")}</legend>
                  <div className="rs-stack" style={{ gap: 4, maxHeight: 220, overflowY: "auto" }}>
                    {data.rels.map((r) => (
                      <label key={r.id} className="rs-row rs-small" style={{ gap: 6 }}>
                        <input type="checkbox" name="releaseIds" value={r.id} defaultChecked={Boolean(vuln) && r.hits > 0} /> {r.product} <span className="rs-mono">{r.version}</span>
                        {vuln && r.hits > 0 && <span className="rs-chip info">has finding</span>}
                      </label>
                    ))}
                  </div>
                </fieldset>
                <label className="rs-field"><span>{t("Summary (optional)")}</span><textarea className="rs-textarea" name="summary" maxLength={8000} /></label>
                <div className="rs-grid cols-2">
                  <label className="rs-field"><span>{t("Tracking ID (optional)")}</span><input className="rs-input rs-mono" name="trackingId" placeholder="auto" /></label>
                  <label className="rs-field"><span>{t("Distribution")}</span>
                    <select className="rs-select" name="tlp" defaultValue="WHITE">
                      <option value="WHITE">{t("TLP:WHITE — public")}</option>
                      <option value="GREEN">{t("TLP:GREEN — community")}</option>
                      <option value="AMBER">{t("TLP:AMBER — limited")}</option>
                      <option value="RED">{t("TLP:RED — named recipients")}</option>
                    </select>
                  </label>
                </div>
                <div className="rs-row"><SubmitButton className="rs-btn primary" pendingLabel={t("Creating…")}>{t("Create draft")}</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
