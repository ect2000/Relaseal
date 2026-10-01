import Link from "next/link";
import { notFound } from "next/navigation";
import { GitBranch, RefreshCw, GitCompare } from "lucide-react";
import { eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products, providerConnections } from "@/server/db/schema";
import { getProductBySlug, productRepositories } from "@/server/services/products";
import { productReleaseList } from "@/server/services/queries";
import { EVIDENCE_REQUIREMENTS } from "@/server/domain/completeness";
import { can } from "@/server/domain/roles";
import { ServiceError } from "@/server/services/core";
import { githubAppConfigured } from "@/server/env";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { ApprovalChip, Bar, When } from "@/components/app/bits";
import { TYPE_LABEL } from "@/components/app/labels";
import { addReleaseAction, connectRepositoryAction, syncRepositoryAction, updatePolicyAction } from "../../actions";

export async function generateMetadata({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org, product } = await params;
  const ctx = await requireOrg(org);
  const [row] = await withOrg(ctx.org.id, (tx) => tx.select({ name: products.name }).from(products).where(eq(products.slug, product)));
  return { title: row?.name ?? "Product" };
}

export default async function ProductPage({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const data = await withOrg(ctx.org.id, async (tx) => {
    try {
      const product = await getProductBySlug(tx, productSlug);
      const [repos, list, connections] = await Promise.all([
        productRepositories(tx, product.id),
        productReleaseList(tx, product.id),
        tx.select().from(providerConnections).where(eq(providerConnections.mode, "github_app")),
      ]);
      return { product, repos, list, connections };
    } catch (e) {
      if (e instanceof ServiceError && e.code === "not_found") return null;
      throw e;
    }
  });
  if (!data) notFound();
  const { product, repos, list, connections } = data;
  const base = `/app/${slug}/products/${product.slug}`;
  const write = can(ctx.role, "product.write");
  const appReady = githubAppConfigured();

  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb">
        <Link href={`/app/${slug}/products`}>Products</Link>
        <span aria-hidden>/</span>
        <span aria-current="page">{product.name}</span>
      </nav>
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{product.name}</h1>
          <p className="rs-sub">
            {TYPE_LABEL[product.productType]} · {list.total} release{list.total === 1 ? "" : "s"}
            {product.description ? ` · ${product.description}` : ""}
          </p>
        </div>
        {list.items.length >= 2 && (
          <Link className="rs-btn" href={`${base}/diff?from=${list.items[1].id}&to=${list.items[0].id}`}>
            <GitCompare size={14} /> Compare releases
          </Link>
        )}
      </div>

      <div className="rs-grid side">
        <section className="rs-card" aria-labelledby="releases">
          <header>
            <h2 id="releases">Releases</h2>
            <span className="rs-small rs-muted">Evidence completeness per release</span>
          </header>
          {list.items.length === 0 ? (
            <div className="rs-empty">
              <strong>No releases yet</strong>
              {repos.length ? "Releases appear here once the repository sync completes." : "Connect a repository, or add a release manually."}
            </div>
          ) : (
            <div className="rs-table-wrap">
              <table className="rs-table stack">
                <thead>
                  <tr><th>Version</th><th>Published</th><th>Evidence</th><th className="num">Components</th><th className="num">Pending</th><th>Approval</th></tr>
                </thead>
                <tbody>
                  {list.items.map((r) => (
                    <tr key={r.id}>
                      <td data-label="Version">
                        <Link className="rs-link rs-mono" href={`${base}/releases/${r.id}`}>{r.version}</Link>
                        {r.prerelease && <span className="rs-chip" style={{ marginLeft: 6 }}>pre-release</span>}
                        {r.source === "manual" && <span className="rs-chip" style={{ marginLeft: 6 }}>manual</span>}
                      </td>
                      <td data-label="Published"><When date={r.publishedAt} /></td>
                      <td data-label="Evidence"><span className="rs-row" style={{ gap: 8 }}><Bar percent={r.percent} /><span className="rs-mono">{r.complete}/{r.required}</span></span></td>
                      <td data-label="Components" className="num">{r.components ?? "—"}</td>
                      <td data-label="Pending" className="num">{r.pending ? <span className="st-attention">{r.pending}</span> : r.findings ? 0 : "—"}</td>
                      <td data-label="Approval"><ApprovalChip approval={r.approval} digest={r.digest} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <div className="rs-stack">
          <section className="rs-card" aria-labelledby="repos">
            <header><h2 id="repos">Repositories</h2></header>
            <div className="rs-body rs-stack">
              {repos.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>No repository connected.</p>}
              {repos.map((r) => (
                <div key={r.id} className="rs-stack" style={{ gap: 6 }}>
                  <div className="rs-row" style={{ justifyContent: "space-between" }}>
                    <a className="rs-link rs-row" style={{ gap: 6 }} href={r.htmlUrl ?? "#"} target="_blank" rel="noreferrer noopener">
                      <GitBranch size={14} /> {r.fullName}
                    </a>
                    <span className="rs-chip">{r.mode === "public" ? "public read" : "GitHub App"}</span>
                  </div>
                  <span className="rs-small rs-muted">Last sync: <When date={r.lastSyncedAt} time /></span>
                  {r.syncError && <p className="rs-alert error" style={{ margin: 0 }}>{r.syncError}</p>}
                  {write && (
                    <ActionForm action={syncRepositoryAction.bind(null, slug, r.id)} className="rs-row">
                      <SubmitButton className="rs-btn sm" pendingLabel="Queuing…"><RefreshCw size={12} /> Sync releases</SubmitButton>
                    </ActionForm>
                  )}
                </div>
              ))}
              {write && (
                <ActionForm action={connectRepositoryAction.bind(null, slug, product.id)} resetOnSuccess>
                  <label className="rs-field">
                    <span>Connect GitHub repository</span>
                    <input className="rs-input rs-mono" name="repository" placeholder="owner/name or https://github.com/owner/name" required />
                  </label>
                  {connections.length > 0 ? (
                    <label className="rs-field">
                      <span>Access</span>
                      <select className="rs-select" name="connectionId" defaultValue={connections[0].id}>
                        {connections.map((c) => <option key={c.id} value={c.id}>GitHub App · {c.externalAccount ?? c.displayName}</option>)}
                        <option value="">Public repository (read-only, no credentials)</option>
                      </select>
                    </label>
                  ) : (
                    <small className="rs-small rs-muted">
                      Public repositories are read without credentials.{" "}
                      {appReady ? (
                        <Link className="rs-link" href={`/app/${slug}/settings`}>Install the GitHub App</Link>
                      ) : (
                        "Private repositories need the GitHub App (not configured on this deployment)"
                      )}
                      .
                    </small>
                  )}
                  <div className="rs-row"><SubmitButton pendingLabel="Connecting…">Connect</SubmitButton></div>
                </ActionForm>
              )}
            </div>
          </section>

          {write && (
            <section className="rs-card" aria-labelledby="manual">
              <header><h2 id="manual">Add release</h2></header>
              <div className="rs-body">
                <ActionForm action={addReleaseAction.bind(null, slug, product.id)} resetOnSuccess>
                  <label className="rs-field"><span>Version</span><input className="rs-input rs-mono" name="version" required maxLength={128} placeholder="v3.8.12" /></label>
                  {repos.length > 0 && (
                    <label className="rs-field">
                      <span>Collect from repository</span>
                      <select className="rs-select" name="repositoryId" defaultValue={repos[0].id}>
                        {repos.map((r) => <option key={r.id} value={r.id}>{r.fullName} (tag = version)</option>)}
                        <option value="">None — manual evidence only</option>
                      </select>
                    </label>
                  )}
                  <label className="rs-field">
                    <span>Commit SHA (optional, manual releases)</span>
                    <input className="rs-input rs-mono" name="commitSha" pattern="[0-9a-fA-F]{40}" maxLength={40} placeholder="40-character SHA" />
                  </label>
                  <div className="rs-row"><SubmitButton pendingLabel="Adding…">Add release</SubmitButton></div>
                </ActionForm>
              </div>
            </section>
          )}

          <section className="rs-card" aria-labelledby="policy">
            <header><h2 id="policy">Evidence policy</h2></header>
            <div className="rs-body">
              <ActionForm action={updatePolicyAction.bind(null, slug, product.id)}>
                <fieldset disabled={!can(ctx.role, "release.approve")} style={{ border: 0, padding: 0, margin: 0, display: "grid", gap: 6 }}>
                  <legend className="rs-small rs-muted" style={{ marginBottom: 6 }}>Evidence required for every release of this product. Completeness = satisfied ÷ required.</legend>
                  {EVIDENCE_REQUIREMENTS.map((r) => (
                    <label key={r.key} className="rs-row rs-small" style={{ gap: 8, alignItems: "flex-start", flexWrap: "nowrap" }}>
                      <input type="checkbox" name="required" value={r.key} defaultChecked={product.requiredEvidence.includes(r.key)} style={{ marginTop: 3 }} />
                      <span><strong style={{ fontWeight: 600 }}>{r.label}</strong><br /><span className="rs-muted">{r.help}</span></span>
                    </label>
                  ))}
                </fieldset>
                {can(ctx.role, "release.approve") && <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Saving…">Save policy</SubmitButton></div>}
              </ActionForm>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
