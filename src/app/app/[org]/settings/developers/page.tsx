import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { listApiTokens } from "@/server/services/api-tokens";
import { EVENT_TYPES, listWebhooks } from "@/server/services/events";
import { siteUrl } from "@/lib/site";
import { ActionForm, CopyButton, SubmitButton } from "@/components/app/forms";
import { isNull } from "drizzle-orm";
import { products } from "@/server/db/schema";
import { ciTemplates } from "@/server/ci/templates";
import { When } from "@/components/app/bits";
import { SecretForm } from "./secret-form";
import { createTokenAction, createWebhookAction, revokeTokenAction, toggleWebhookAction } from "./actions";

export const metadata = { title: "API & webhooks" };

export default async function Developers({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ product?: string }> }) {
  const { org: slug } = await params;
  const { product } = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const [tokens, hooks] = await Promise.all([manage ? listApiTokens(ctx.org.id) : Promise.resolve([]), withOrg(ctx.org.id, (tx) => listWebhooks(tx))]);
  const base = siteUrl();
  const productList = await withOrg(ctx.org.id, (tx) => tx.select({ slug: products.slug, name: products.name }).from(products).where(isNull(products.archivedAt)).orderBy(products.name));
  const selected = productList.find((p) => p.slug === product)?.slug ?? productList[0]?.slug ?? "";
  const templates = ciTemplates({ url: base, product: selected });
  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/settings`}>Settings</Link><span aria-hidden>/</span><span aria-current="page">API &amp; webhooks</span></nav>
      <h1 className="rs-h1">API &amp; webhooks</h1>
      <p className="rs-sub">Push releases and SBOMs from any CI (GitHub Actions, GitLab CI, Jenkins, Azure Pipelines…), read passports, and receive signed events.</p>

      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="tok">
          <header><h2 id="tok">API tokens</h2></header>
          {!manage ? (
            <div className="rs-empty">Only admins can manage API tokens.</div>
          ) : (
            <>
              <table className="rs-table stack">
                <thead><tr><th>Name</th><th>Scopes</th><th>Last used</th><th /></tr></thead>
                <tbody>
                  {tokens.map((t) => (
                    <tr key={t.id}>
                      <td data-label="Name">{t.name}<div className="rs-mono rs-small rs-muted">rsl_{t.prefix}_…</div></td>
                      <td data-label="Scopes">{t.scopes.join(", ")}</td>
                      <td data-label="Last used"><When date={t.lastUsedAt} /></td>
                      <td data-label="">
                        {t.revokedAt ? <span className="rs-chip">revoked</span> : t.expiresAt && t.expiresAt < new Date() ? <span className="rs-chip">expired</span> : (
                          <ActionForm action={revokeTokenAction.bind(null, slug, t.id)} className="rs-row"><SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">Revoke</SubmitButton></ActionForm>
                        )}
                      </td>
                    </tr>
                  ))}
                  {!tokens.length && <tr><td className="rs-muted">No tokens.</td></tr>}
                </tbody>
              </table>
              <div className="rs-body" style={{ borderTop: "1px solid var(--line)" }}>
                <SecretForm action={createTokenAction.bind(null, slug)} submit="Create token">
                  <label className="rs-field"><span>Name</span><input className="rs-input" name="name" required minLength={2} maxLength={80} placeholder="gitlab-ci main pipeline" /></label>
                  <div className="rs-row">
                    <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="scopes" value="read" defaultChecked /> read</label>
                    <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="scopes" value="write" defaultChecked /> write (releases, SBOMs)</label>
                    <label className="rs-row rs-small" style={{ gap: 4 }}>expires in <input className="rs-input" name="days" type="number" min={1} max={730} defaultValue={90} style={{ width: 80, height: 28 }} /> days</label>
                  </div>
                </SecretForm>
              </div>
            </>
          )}
        </section>

        <section className="rs-card" aria-labelledby="wh">
          <header><h2 id="wh">Webhooks</h2></header>
          <table className="rs-table stack">
            <thead><tr><th>Endpoint</th><th>Events</th><th>Status</th><th /></tr></thead>
            <tbody>
              {hooks.endpoints.map((e) => (
                <tr key={e.id}>
                  <td data-label="Endpoint" className="rs-mono rs-break" style={{ fontSize: 11 }}>{e.url}</td>
                  <td data-label="Events" className="rs-small">{e.events.join(", ")}</td>
                  <td data-label="Status">
                    <span className={`rs-chip ${!e.active ? "" : e.failures ? "warn" : "ok"}`}>{e.active ? (e.failures ? `${e.failures} failures` : "active") : "disabled"}</span>
                    {e.lastStatus ? <div className="rs-small rs-muted">last HTTP {e.lastStatus}</div> : null}
                  </td>
                  <td data-label="">
                    {manage && (
                      <ActionForm action={toggleWebhookAction.bind(null, slug, e.id, !e.active)} className="rs-row">
                        <SubmitButton className="rs-btn sm ghost" pendingLabel="…">{e.active ? "Disable" : "Enable"}</SubmitButton>
                      </ActionForm>
                    )}
                  </td>
                </tr>
              ))}
              {!hooks.endpoints.length && <tr><td className="rs-muted">No endpoints.</td></tr>}
            </tbody>
          </table>
          {manage && (
            <div className="rs-body" style={{ borderTop: "1px solid var(--line)" }}>
              <SecretForm action={createWebhookAction.bind(null, slug)} submit="Add endpoint">
                <label className="rs-field"><span>HTTPS URL</span><input className="rs-input" name="url" type="url" required placeholder="https://hooks.example.com/relaseal" /></label>
                <fieldset style={{ border: 0, padding: 0, margin: 0 }} className="rs-row">
                  <legend className="sr-only">Events</legend>
                  {EVENT_TYPES.map((t) => <label key={t} className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="events" value={t} defaultChecked /> <span className="rs-mono">{t}</span></label>)}
                </fieldset>
              </SecretForm>
            </div>
          )}
          {hooks.recent.length > 0 && (
            <details style={{ padding: "0 16px 14px" }}>
              <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>Recent deliveries</summary>
              <table className="rs-table"><tbody>
                {hooks.recent.map((d) => <tr key={d.id}><td className="rs-mono">{d.type}</td><td>{d.status}</td><td className="rs-muted">{d.responseStatus ?? "—"} · {d.attempts} attempt(s)</td><td><When date={d.createdAt} time /></td></tr>)}
              </tbody></table>
            </details>
          )}
        </section>
      </div>

      <section className="rs-card" aria-labelledby="ci" id="ci">
        <header><h2 id="ci">CI templates</h2><span className="rs-small rs-muted">release, SBOM, artifact digests, image, scanner results and Sigstore bundles in one step</span></header>
        <div className="rs-body rs-stack" style={{ gap: 12 }}>
          <form method="get" className="rs-row" style={{ flexWrap: "nowrap" }}>
            <label className="rs-row rs-small" style={{ gap: 6, minWidth: 0 }}>
              <span>Product</span>
              <select className="rs-select" name="product" defaultValue={selected} style={{ minWidth: 0 }}>
                {productList.map((p) => <option key={p.slug} value={p.slug}>{p.name}</option>)}
              </select>
            </label>
            <button className="rs-btn sm" type="submit">Show</button>
          </form>
          <p className="rs-small rs-muted" style={{ margin: 0 }}>
            Create an API token with the write scope above and store it as the CI secret <span className="rs-mono">RELASEAL_TOKEN</span>. Every template runs{" "}
            <a className="rs-link rs-mono" href={`${base}/ci/relaseal.sh`}>{base}/ci/relaseal.sh</a> (curl only): it registers the release (idempotent), generates the SBOM with syft,
            hashes <span className="rs-mono">RELASEAL_ARTIFACTS</span>, scans with trivy or grype, and uploads Sigstore bundles from <span className="rs-mono">RELASEAL_BUNDLES</span>.
          </p>
          {templates.map((t, i) => (
            <details key={t.id} open={i === 0} className="rs-card pad" style={{ background: "var(--panel2)" }}>
              <summary style={{ cursor: "pointer" }}><strong className="rs-small">{t.label}</strong> <span className="rs-small rs-muted rs-mono">{t.file}</span></summary>
              <p className="rs-small rs-muted">{t.secretHelp}</p>
              <pre className="rs-input rs-mono rs-small" style={{ whiteSpace: "pre", overflowX: "auto", height: "auto", padding: 10 }}>{t.body}</pre>
              <div className="rs-row"><CopyButton value={t.body} label={`Copy ${t.label}`} /></div>
            </details>
          ))}
          <p className="rs-small" style={{ margin: 0 }}>
            Endpoints: <span className="rs-mono">POST /products/{"{slug}"}/releases</span>, <span className="rs-mono">/releases/{"{id}"}/sbom</span>, <span className="rs-mono">/artifacts</span>,{" "}
            <span className="rs-mono">/images</span>, <span className="rs-mono">/scan-results</span>, <span className="rs-mono">/attestations</span>; read <span className="rs-mono">GET /releases/{"{id}"}</span> (passport),{" "}
            <span className="rs-mono">/releases/{"{id}"}/vex</span>, <span className="rs-mono">/vulnerabilities/{"{CVE|GHSA}"}</span>.
          </p>
          <p className="rs-small" style={{ margin: 0 }}>
            Webhooks carry <span className="rs-mono">Relaseal-Signature: v1=HMAC_SHA256(secret, timestamp + &quot;.&quot; + body)</span> and{" "}
            <span className="rs-mono">Relaseal-Timestamp</span>. Reject timestamps older than five minutes.
          </p>
        </div>
      </section>
    </div>
  );
}
