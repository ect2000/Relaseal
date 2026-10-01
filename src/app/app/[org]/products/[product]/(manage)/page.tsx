import Link from "next/link";
import { notFound } from "next/navigation";
import { GitBranch, RefreshCw, GitCompare } from "lucide-react";
import { and, eq, ne } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products, providerConnections } from "@/server/db/schema";
import { getProductBySlug, productRepositories } from "@/server/services/products";
import { productReleaseList } from "@/server/services/queries";
import { EVIDENCE_REQUIREMENTS } from "@/server/domain/completeness";
import { can } from "@/server/domain/roles";
import { ServiceError } from "@/server/services/core";
import { githubAppConfigured } from "@/server/env";
import { browseRepositories } from "@/server/services/connections";
import { providerMeta } from "@/server/providers/registry";
import type { NormalizedRepository } from "@/server/providers/types";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { ApprovalChip, Bar, When } from "@/components/app/bits";
import { addReleaseAction, connectRepositoryAction, syncRepositoryAction, updatePolicyAction } from "../../../actions";

export async function generateMetadata({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org, product } = await params;
  const ctx = await requireOrg(org);
  const [row] = await withOrg(ctx.org.id, (tx) => tx.select({ name: products.name }).from(products).where(eq(products.slug, product)));
  return { title: row?.name ?? "Product" };
}

export default async function ProductPage({
  params,
  searchParams,
}: {
  params: Promise<{ org: string; product: string }>;
  searchParams: Promise<{ browse?: string; q?: string }>;
}) {
  const { org: slug, product: productSlug } = await params;
  const { browse, q } = await searchParams;
  const ctx = await requireOrg(slug);
  const data = await withOrg(ctx.org.id, async (tx) => {
    try {
      const product = await getProductBySlug(tx, productSlug);
      const [repos, list, connections] = await Promise.all([
        productRepositories(tx, product.id),
        productReleaseList(tx, product.id),
        tx
          .select({ id: providerConnections.id, provider: providerConnections.provider, mode: providerConnections.mode, displayName: providerConnections.displayName, externalAccount: providerConnections.externalAccount })
          .from(providerConnections)
          .where(and(ne(providerConnections.mode, "public"), eq(providerConnections.status, "active"))),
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
  const admin = can(ctx.role, "org.manage");
  const browsing = admin && browse ? connections.find((c) => c.id === browse && c.mode === "token") : undefined;
  let found: NormalizedRepository[] = [];
  let browseError: string | null = null;
  if (browsing) {
    try {
      found = await browseRepositories(ctx.org.id, browsing.id, q ?? "");
    } catch (e) {
      browseError = e instanceof ServiceError ? e.message : "Could not list repositories.";
    }
  }
  const tracked = new Set(repos.map((r) => r.fullName.toLowerCase()));
  const sourceLabel = (c: { provider: string; mode: string; displayName: string; externalAccount: string | null }) =>
    c.mode === "github_app" ? `GitHub App · ${c.externalAccount ?? c.displayName}` : c.displayName;

  return (
    <div className="rs-stack">
      <div className="rs-row" style={{ justifyContent: "space-between" }}>
        <p className="rs-sub" style={{ margin: 0 }}>
          {list.total} release{list.total === 1 ? "" : "s"}
          {product.description ? ` · ${product.description}` : ""}
        </p>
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
                    <span className="rs-chip">{r.mode === "public" ? "public read" : r.mode === "github_app" ? "GitHub App" : (providerMeta(r.provider)?.label ?? r.provider)}</span>
                  </div>
                  <span className="rs-small rs-muted">Last sync: <When date={r.lastSyncedAt} time /></span>
                  <WebhookStatus repo={r} />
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
                    <span>Connect repository</span>
                    <input className="rs-input rs-mono" name="repository" placeholder="owner/name or the repository URL" required />
                  </label>
                  <label className="rs-field">
                    <span>Source</span>
                    <select className="rs-select" name="connectionId" defaultValue={admin && connections[0] ? connections[0].id : ""}>
                      {admin && connections.map((c) => <option key={c.id} value={c.id}>{sourceLabel(c)}</option>)}
                      <option value="">Public GitHub repository (read-only, no credentials)</option>
                    </select>
                  </label>
                  {connections.length === 0 && (
                    <small className="rs-small rs-muted">
                      GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo, GitHub Enterprise{appReady ? " and the GitHub App" : ""}:{" "}
                      <Link className="rs-link" href={`/app/${slug}/settings#integrations`}>connect them in Settings</Link>.
                    </small>
                  )}
                  {!admin && connections.length > 0 && <small className="rs-small rs-muted">Only admins connect repositories through an integration.</small>}
                  <div className="rs-row"><SubmitButton pendingLabel="Connecting…">Connect</SubmitButton></div>
                </ActionForm>
              )}
              {write && admin && connections.some((c) => c.mode === "token") && (
                <form method="get" className="rs-stack" style={{ gap: 8, borderTop: "1px solid var(--line)", paddingTop: 12 }}>
                  <span className="rs-small" style={{ fontWeight: 600 }}>Browse repositories</span>
                  <div className="rs-row" style={{ flexWrap: "nowrap" }}>
                    <select className="rs-select" name="browse" defaultValue={browsing?.id ?? connections.find((c) => c.mode === "token")?.id} aria-label="Connection" style={{ flex: 1, minWidth: 0 }}>
                      {connections.filter((c) => c.mode === "token").map((c) => <option key={c.id} value={c.id}>{c.displayName}</option>)}
                    </select>
                    <input className="rs-input" name="q" defaultValue={q ?? ""} placeholder="Filter" aria-label="Filter repositories" style={{ width: 120 }} />
                    <button className="rs-btn sm" type="submit">List</button>
                  </div>
                  {browseError && <p className="rs-alert error" style={{ margin: 0 }}>{browseError}</p>}
                  {browsing && !browseError && found.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>No repositories visible to this connection{q ? " match the filter" : ""}.</p>}
                </form>
              )}
              {browsing && found.length > 0 && (
                <ul className="rs-stack" style={{ gap: 4, listStyle: "none", margin: 0, padding: 0, maxHeight: 320, overflowY: "auto" }} aria-label="Repositories">
                  {found.map((r) => (
                    <li key={r.externalId} className="rs-row" style={{ justifyContent: "space-between", flexWrap: "nowrap" }}>
                      <span className="rs-small rs-mono rs-break" style={{ minWidth: 0 }}>{r.fullName}{r.isPrivate && <span className="rs-chip" style={{ marginLeft: 6 }}>private</span>}</span>
                      {tracked.has(r.fullName.toLowerCase()) ? (
                        <span className="rs-chip ok">connected</span>
                      ) : (
                        <ActionForm action={connectRepositoryAction.bind(null, slug, product.id)} className="rs-row">
                          <input type="hidden" name="repository" value={r.fullName} />
                          <input type="hidden" name="connectionId" value={browsing.id} />
                          <SubmitButton className="rs-btn sm" pendingLabel="…">Connect</SubmitButton>
                        </ActionForm>
                      )}
                    </li>
                  ))}
                </ul>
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

/** Automatic webhook state for repositories connected through a token or OAuth integration. */
function WebhookStatus({ repo }: { repo: { mode: string; manageWebhooks: boolean; metadata: unknown } }) {
  if (repo.mode === "github_app") return <span className="rs-small rs-muted">Webhooks: GitHub App (automatic)</span>;
  if (repo.mode === "public") return null;
  const w = (repo.metadata as { webhook?: { status: string; error?: string } } | null)?.webhook;
  if (!repo.manageWebhooks) return <span className="rs-small rs-muted">Webhooks: manual (see Settings → Integrations) · checked every 6 h</span>;
  if (!w) return <span className="rs-small rs-muted">Webhook: being set up…</span>;
  if (w.status === "active") return <span className="rs-small"><span className="rs-chip ok">webhook active</span> new releases are captured immediately</span>;
  if (w.status === "failed") return <p className="rs-alert warn" style={{ margin: 0 }}>{w.error} Until then, releases are checked every 6 hours.</p>;
  return <span className="rs-small rs-muted">Webhook: {w.status}</span>;
}
