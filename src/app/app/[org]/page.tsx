import Link from "next/link";
import { ArrowRight, Plus } from "lucide-react";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { orgOverview } from "@/server/services/queries";
import { can } from "@/server/domain/roles";
import { ApprovalChip, Bar, When } from "@/components/app/bits";
import { pendingCounts } from "@/server/services/discovery";

export const metadata = { title: "Overview" };

export default async function Overview({ params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const [o, pending] = await Promise.all([withOrg(ctx.org.id, (tx) => orgOverview(tx)), pendingCounts(ctx.org.id)]);
  const newRepos = [...pending.values()].reduce((a, b) => a + b, 0);
  const base = `/app/${slug}`;
  const avg = o.recent.length ? Math.round(o.recent.reduce((s, r) => s + r.percent, 0) / o.recent.length) : 0;

  if (!o.products.length)
    return (
      <div className="rs-stack" style={{ maxWidth: 720 }}>
        <p className="rs-eyebrow">Step 2 of 3</p>
        <h1 className="rs-h1">Add your first product</h1>
        <p className="rs-sub">
          A product is what you place on the market: a desktop app, an agent, an SDK, firmware. Each product has releases, and each release gets a
          Release Passport.
        </p>
        <ol className="rs-card pad rs-small" style={{ margin: 0, paddingLeft: 34, lineHeight: 2, listStyle: "decimal" }}>
          <li>Create the product — or connect GitLab, Bitbucket, Azure DevOps, Gitea or GitHub in Settings and import your repositories in one click (one product each).</li>
          <li>Connect its repository (public GitHub repositories work immediately).</li>
          <li>Relaseal discovers releases and captures commit, CI, artifact and check evidence.</li>
          <li>Attach an SBOM; Relaseal correlates vulnerabilities through OSV.</li>
          <li>Review findings, record a risk review, approve — export the passport.</li>
        </ol>
        {newRepos > 0 && (
          <p className="rs-alert info" style={{ margin: 0 }}>
            {newRepos} repositor{newRepos === 1 ? "y is" : "ies are"} ready to import. <Link className="rs-link" href={`${base}/repositories`}>Import them →</Link>
          </p>
        )}
        {can(ctx.role, "product.write") && (
          <p className="rs-row">
            <Link className="rs-btn primary" href={`${base}/products/new`}>
              <Plus size={14} /> Add product
            </Link>
            {can(ctx.role, "org.manage") && (
              <Link className="rs-btn" href={`${base}/settings#integrations`}>
                Connect a code host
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
          <h1 className="rs-h1">Overview</h1>
          <p className="rs-sub">Evidence state of your most recent releases.</p>
        </div>
        {can(ctx.role, "product.write") && (
          <Link className="rs-btn" href={`${base}/products/new`}>
            <Plus size={14} /> Add product
          </Link>
        )}
      </div>

      <div className="rs-grid cols-4">
        <div className="rs-card rs-stat"><b>{o.products.length}</b><span>Products</span></div>
        <div className="rs-card rs-stat"><b>{o.releaseCount}</b><span>Releases tracked</span></div>
        <div className="rs-card rs-stat"><b>{avg}%</b><span>Avg. evidence completeness (recent)</span></div>
        <Link href={`${base}/vulnerabilities?status=pending`} className="rs-card rs-stat">
          <b className={o.pendingFindings ? "st-attention" : ""}>{o.pendingFindings}</b>
          <span>Findings awaiting a decision</span>
        </Link>
      </div>

      {newRepos > 0 && (
        <p className="rs-alert info">
          {newRepos} new repositor{newRepos === 1 ? "y" : "ies"} found in your integrations. <Link className="rs-link" href={`${base}/repositories`}>Review and import →</Link>
        </p>
      )}

      {(o.jobs.queued || o.jobs.running) ? (
        <p className="rs-alert info">Collecting evidence in the background: {(o.jobs.queued ?? 0) + (o.jobs.running ?? 0)} job(s) in progress. Refresh in a moment.</p>
      ) : null}
      {o.failedJobs.length > 0 && (
        <div className="rs-alert warn">
          <strong>Some background jobs failed in the last 7 days.</strong>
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
          <h2 id="recent">Recent releases</h2>
          <Link className="rs-link rs-small" href={`${base}/products`}>All products <ArrowRight size={12} style={{ verticalAlign: "middle" }} /></Link>
        </header>
        {o.recent.length === 0 ? (
          <div className="rs-empty"><strong>No releases yet</strong>Connect a repository or add a release on a product page.</div>
        ) : (
          <div className="rs-table-wrap">
            <table className="rs-table stack">
              <thead>
                <tr><th>Release</th><th>Product</th><th>Published</th><th>Evidence</th><th className="num">Pending findings</th><th>Approval</th></tr>
              </thead>
              <tbody>
                {o.recent.map((r) => (
                  <tr key={r.id}>
                    <td data-label="Release"><Link className="rs-link rs-mono" href={`${base}/products/${r.productSlug}/releases/${r.id}`}>{r.version}</Link></td>
                    <td data-label="Product">{r.productName}</td>
                    <td data-label="Published"><When date={r.publishedAt} /></td>
                    <td data-label="Evidence"><span className="rs-row" style={{ gap: 8 }}><Bar percent={r.percent} /> <span className="rs-mono">{r.percent}%</span></span></td>
                    <td data-label="Pending findings" className="num">{r.pending ? <span className="st-attention">{r.pending}</span> : r.findings ? "0" : "—"}</td>
                    <td data-label="Approval"><ApprovalChip approval={r.approval} digest={r.digest} /></td>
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
