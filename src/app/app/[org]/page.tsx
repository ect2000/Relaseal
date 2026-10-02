import Link from "next/link";
import { ArrowRight, Plus } from "lucide-react";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { orgOverview } from "@/server/services/queries";
import { can } from "@/server/domain/roles";
import { ApprovalChip, Bar, When } from "@/components/app/bits";
import { pendingCounts } from "@/server/services/discovery";
import { getT } from "@/server/i18n";

export const metadata = { title: "Overview" };

export default async function Overview({ params }: { params: Promise<{ org: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const [o, pending] = await Promise.all([withOrg(ctx.org.id, (tx) => orgOverview(tx)), pendingCounts(ctx.org.id)]);
  const newRepos = [...pending.values()].reduce((a, b) => a + b, 0);
  const base = `/app/${slug}`;
  const avg = o.recent.length ? Math.round(o.recent.reduce((s, r) => s + r.percent, 0) / o.recent.length) : 0;

  if (!o.products.length)
    return (
      <div className="rs-stack" style={{ maxWidth: 720 }}>
        <p className="rs-eyebrow">{t("Step 2 of 3")}</p>
        <h1 className="rs-h1">{t("Add your first product")}</h1>
        <p className="rs-sub">
          A product is what you place on the market: a desktop app, an agent, an SDK, firmware. Each product has releases, and each release gets a
          Release Passport.
        </p>
        <ol className="rs-card pad rs-small" style={{ margin: 0, paddingLeft: 34, lineHeight: 2, listStyle: "decimal" }}>
          <li>{t("Create the product — or connect GitLab, Bitbucket, Azure DevOps, Gitea or GitHub in Settings and import your repositories in one click (one product each).")}</li>
          <li>{t("Connect its repository (public GitHub repositories work immediately).")}</li>
          <li>{t("Relaseal discovers releases and captures commit, CI, artifact and check evidence.")}</li>
          <li>{t("Attach an SBOM; Relaseal correlates vulnerabilities through OSV.")}</li>
          <li>{t("Review findings, record a risk review, approve — export the passport.")}</li>
        </ol>
        {newRepos > 0 && (
          <p className="rs-alert info" style={{ margin: 0 }}>
            {newRepos} repositor{newRepos === 1 ? "y is" : "ies are"} ready to import. <Link className="rs-link" href={`${base}/repositories`}>{t("Import them →")}</Link>
          </p>
        )}
        {can(ctx.role, "product.write") && (
          <p className="rs-row">
            <Link className="rs-btn primary" href={`${base}/products/new`}>
              <Plus size={14} /> {t("Add product")}
            </Link>
            {can(ctx.role, "org.manage") && (
              <Link className="rs-btn" href={`${base}/settings#integrations`}>
                {t("Connect a code host")}
              </Link>
            )}
          </p>
        )}
      </div>
    );

  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Overview")}</h1>
          <p className="rs-sub">{t("Evidence state of your most recent releases.")}</p>
        </div>
        {can(ctx.role, "product.write") && (
          <Link className="rs-btn" href={`${base}/products/new`}>
            <Plus size={14} /> {t("Add product")}
          </Link>
        )}
      </div>

      <div className="rs-grid cols-4">
        <div className="rs-card rs-stat"><b>{o.products.length}</b><span>{t("Products")}</span></div>
        <div className="rs-card rs-stat"><b>{o.releaseCount}</b><span>{t("Releases tracked")}</span></div>
        <div className="rs-card rs-stat"><b>{avg}%</b><span>{t("Avg. evidence completeness (recent)")}</span></div>
        <Link href={`${base}/vulnerabilities?status=pending`} className="rs-card rs-stat">
          <b className={o.pendingFindings ? "st-attention" : ""}>{o.pendingFindings}</b>
          <span>{t("Findings awaiting a decision")}</span>
        </Link>
      </div>

      {newRepos > 0 && (
        <p className="rs-alert info">
          {newRepos} new repositor{newRepos === 1 ? "y" : "ies"} found in your integrations. <Link className="rs-link" href={`${base}/repositories`}>{t("Review and import →")}</Link>
        </p>
      )}

      {(o.jobs.queued || o.jobs.running) ? (
        <p className="rs-alert info">Collecting evidence in the background: {(o.jobs.queued ?? 0) + (o.jobs.running ?? 0)} job(s) in progress. Refresh in a moment.</p>
      ) : null}
      {o.failedJobs.length > 0 && (
        <div className="rs-alert warn">
          <strong>{t("Some background jobs failed in the last 7 days.")}</strong>
          <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
            {o.failedJobs.map((j, i) => (
              <li key={i}>
                <span className="rs-mono">{j.kind}</span>: {j.lastError}
              </li>
            ))}
          </ul>
        </div>
      )}

      <section className="rs-card" aria-labelledby="recent">
        <header>
          <h2 id="recent">{t("Recent releases")}</h2>
          <Link className="rs-link rs-small" href={`${base}/products`}>{t("All products")} <ArrowRight size={12} style={{ verticalAlign: "middle" }} /></Link>
        </header>
        {o.recent.length === 0 ? (
          <div className="rs-empty"><strong>{t("No releases yet")}</strong>{t("Connect a repository or add a release on a product page.")}</div>
        ) : (
          <div className="rs-table-wrap">
            <table className="rs-table stack">
              <thead>
                <tr><th>{t("Release")}</th><th>{t("Product")}</th><th>{t("Published")}</th><th>{t("Evidence")}</th><th className="num">{t("Pending findings")}</th><th>{t("Approval")}</th></tr>
              </thead>
              <tbody>
                {o.recent.map((r) => (
                  <tr key={r.id}>
                    <td data-label={t("Release")}><Link className="rs-link rs-mono" href={`${base}/products/${r.productSlug}/releases/${r.id}`}>{r.version}</Link></td>
                    <td data-label={t("Product")}>{r.productName}</td>
                    <td data-label={t("Published")}><When date={r.publishedAt} /></td>
                    <td data-label={t("Evidence")}><span className="rs-row" style={{ gap: 8 }}><Bar percent={r.percent} /> <span className="rs-mono">{r.percent}%</span></span></td>
                    <td data-label={t("Pending findings")} className="num">{r.pending ? <span className="st-attention">{r.pending}</span> : r.findings ? "0" : "—"}</td>
                    <td data-label={t("Approval")}><ApprovalChip approval={r.approval} digest={r.digest} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
