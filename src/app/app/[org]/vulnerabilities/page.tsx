import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { orgVulnerabilities } from "@/server/services/queries";
import { FindingStatus, Severity } from "@/components/app/bits";
import { Pager, pageOf } from "@/components/app/pager";
import { getT } from "@/server/i18n";

export const metadata = { title: "Vulnerabilities" };

export default async function Vulns({
  params,
  searchParams,
}: {
  params: Promise<{ org: string }>;
  searchParams: Promise<{ status?: string; q?: string; page?: string }>;
}) {
  const t = await getT();
  const { org: slug } = await params;
  const { status, q, page } = await searchParams;
  const ctx = await requireOrg(slug);
  const result = await withOrg(ctx.org.id, (tx) => orgVulnerabilities(tx, { status, q: q?.slice(0, 100), page: pageOf(page) }));
  const groups = result.groups;
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Vulnerabilities")}</h1>
          <p className="rs-sub">{t("Every known vulnerability, the components it affects and every release that shipped them.")}</p>
        </div>
        <form className="rs-row" action="">
          <label className="sr-only" htmlFor="vq">{t("Search")}</label>
          <input id="vq" className="rs-input" name="q" defaultValue={q} placeholder={t("CVE, GHSA or package")} style={{ width: 220 }} />
          <select className="rs-select" name="status" defaultValue={status ?? ""} aria-label={t("Status filter")} style={{ width: 170 }}>
            <option value="">{t("All statuses")}</option>
            <option value="pending">{t("Awaiting decision")}</option>
          </select>
          <button className="rs-btn" type="submit">{t("Filter")}</button>
        </form>
      </div>
      {groups.length === 0 ? (
        <div className="rs-card rs-empty"><strong>{t("No matching vulnerabilities")}</strong>{t("Findings appear after an SBOM is imported and scanned.")}</div>
      ) : (
        groups.map((g) => (
          <section key={g.id} className="rs-card">
            <header>
              <h2 className="rs-row" style={{ gap: 10 }}>
                <Severity value={g.severity} />
                <a className="rs-link rs-mono" href={`https://osv.dev/vulnerability/${encodeURIComponent(g.id)}`} target="_blank" rel="noreferrer noopener">
                  {g.id}
                </a>
                <span className="rs-muted rs-mono" style={{ fontWeight: 400 }}>{g.aliases.filter((a) => a.startsWith("CVE-")).join(" ")}</span>
              </h2>
              <span className="rs-small rs-muted">{g.occurrences.length} affected release occurrence(s) · {[...g.components].join(", ")}</span>
            </header>
            {g.summary && <p className="rs-small" style={{ padding: "10px 16px 0", margin: 0 }}>{g.summary}</p>}
            <table className="rs-table stack">
              <thead><tr><th>{t("Product")}</th><th>{t("Release")}</th><th>{t("Component")}</th><th>{t("Status")}</th></tr></thead>
              <tbody>
                {g.occurrences.map((o) => (
                  <tr key={o.occurrenceId}>
                    <td data-label={t("Product")}>{o.productName}</td>
                    <td data-label={t("Release")}>
                      <Link className="rs-link rs-mono" href={`/app/${slug}/products/${o.productSlug}/releases/${o.releaseId}?tab=vulnerabilities`}>{o.releaseVersion}</Link>
                    </td>
                    <td data-label={t("Component")} className="rs-mono">{o.component}@{o.version}</td>
                    <td data-label={t("Status")}><FindingStatus value={o.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        ))
      )}
      <Pager base={`/app/${slug}/vulnerabilities`} params={{ status, q }} page={result.page} pageSize={result.pageSize} total={result.total} />
    </div>
  );
}
