import Link from "next/link";
import { eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { productVariants } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { productFacts } from "@/server/services/compliance";
import { supportHistory, PRODUCT_MARKETS, PRODUCT_DISTRIBUTION } from "@/server/services/inventory";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { productOr404 } from "../../../../../_lib/product";
import { profileAction, variantAction, supportPolicyAction, releaseSupportAction } from "../../../../compliance-actions";

export const metadata = { title: "Profile & support" };

const RULES: Record<string, string> = {
  all: "All releases are supported until the support end date",
  latest_minor_per_major: "Latest release of each major version",
  latest_only: "Only the latest release",
  explicit: "Only releases with an explicit support end date",
};
const DIST: Record<string, string> = {
  download: "Download / installer",
  app_store: "App store",
  package_registry: "Package registry",
  preinstalled: "Pre-installed on hardware",
  saas_component: "Remote data processing for a product",
  physical_device: "Physical device",
};

export default async function Profile({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const { history, facts, variants } = await withOrg(ctx.org.id, async (tx) => ({
    history: await supportHistory(tx, product.id),
    facts: await productFacts(tx, product.id),
    variants: await tx.select().from(productVariants).where(eq(productVariants.productId, product.id)),
  }));
  const write = can(ctx.role, "product.write");
  const approve = can(ctx.role, "release.approve");
  const policy = history[0];
  const base = `/app/${slug}/products/${product.slug}`;
  return (
    <div className="rs-grid cols-2">
      <section className="rs-card" aria-labelledby="profile">
        <header><h2 id="profile">Product profile</h2><span className="rs-small rs-muted">Annex II / Annex VII(1) inputs</span></header>
        <div className="rs-body">
          <ActionForm action={profileAction.bind(null, slug, product.id)}>
            <fieldset disabled={!write} style={{ border: 0, padding: 0, margin: 0, display: "grid", gap: 12 }}>
              <label className="rs-field"><span>Name</span><input className="rs-input" name="name" defaultValue={product.name} required maxLength={120} /></label>
              <label className="rs-field"><span>Short description</span><input className="rs-input" name="description" defaultValue={product.description} maxLength={2000} /></label>
              <label className="rs-field"><span>Intended purpose</span><textarea className="rs-textarea" name="intendedPurpose" defaultValue={product.intendedPurpose} maxLength={4000} placeholder="What the product does, for whom, and in which environment." /></label>
              <div className="rs-grid cols-2">
                <label className="rs-field"><span>Manufacturer</span><input className="rs-input" name="manufacturerName" defaultValue={product.manufacturerName ?? ""} maxLength={200} /></label>
                <label className="rs-field"><span>Manufacturer address</span><input className="rs-input" name="manufacturerAddress" defaultValue={product.manufacturerAddress ?? ""} maxLength={500} /></label>
              </div>
              <div className="rs-grid cols-2">
                <label className="rs-field"><span>Security contact (email or URL)</span><input className="rs-input" name="securityContact" defaultValue={product.securityContact ?? ""} maxLength={320} /></label>
                <label className="rs-field"><span>CVD policy URL</span><input className="rs-input" name="cvdPolicyUrl" type="url" defaultValue={product.cvdPolicyUrl ?? ""} placeholder="https://" /></label>
              </div>
              <fieldset className="rs-field" style={{ border: 0, padding: 0, margin: 0 }}>
                <legend className="rs-small rs-muted">Markets</legend>
                <div className="rs-row">
                  {PRODUCT_MARKETS.map((m) => (
                    <label key={m} className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="markets" value={m} defaultChecked={product.markets.includes(m)} /> {m}</label>
                  ))}
                </div>
              </fieldset>
              <fieldset className="rs-field" style={{ border: 0, padding: 0, margin: 0 }}>
                <legend className="rs-small rs-muted">Distribution</legend>
                <div className="rs-row">
                  {PRODUCT_DISTRIBUTION.map((d) => (
                    <label key={d} className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="distribution" value={d} defaultChecked={product.distribution.includes(d)} /> {DIST[d]}</label>
                  ))}
                </div>
              </fieldset>
              <label className="rs-field">
                <span>Relies on manufacturer-operated remote data processing?</span>
                <select className="rs-select" name="remoteDataProcessing" defaultValue={product.remoteDataProcessing === null ? "" : product.remoteDataProcessing ? "yes" : "no"}>
                  <option value="">Not assessed</option><option value="yes">Yes</option><option value="no">No</option>
                </select>
              </label>
            </fieldset>
            {write && <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Saving…">Save profile</SubmitButton></div>}
          </ActionForm>
        </div>
      </section>

      <div className="rs-stack">
        <section className="rs-card" aria-labelledby="support">
          <header><h2 id="support">Support period</h2>{policy ? <span className="rs-chip ok">{policy.supportStart} → {policy.supportEnd}</span> : <span className="rs-chip warn">Not defined</span>}</header>
          <div className="rs-body rs-stack">
            <p className="rs-small rs-muted" style={{ margin: 0 }}>
              The manufacturer determines the support period (Art 13(8)): at least five years, or the expected use time if shorter. Relaseal records your
              decision and its basis; it does not determine the period for you.
            </p>
            {approve ? (
              <ActionForm action={supportPolicyAction.bind(null, slug, product.id)}>
                <div className="rs-grid cols-2">
                  <label className="rs-field"><span>Support start</span><input className="rs-input" type="date" name="supportStart" required defaultValue={policy?.supportStart} /></label>
                  <label className="rs-field"><span>Support end</span><input className="rs-input" type="date" name="supportEnd" required defaultValue={policy?.supportEnd} /></label>
                </div>
                <label className="rs-field"><span>Supported releases</span>
                  <select className="rs-select" name="releaseRule" defaultValue={policy?.releaseRule ?? "latest_minor_per_major"}>
                    {Object.entries(RULES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select>
                </label>
                <label className="rs-field"><span>Security update policy</span><textarea className="rs-textarea" name="updatePolicy" required minLength={10} defaultValue={policy?.updatePolicy} placeholder="How and how fast security updates are provided for supported releases." /></label>
                <label className="rs-field"><span>Basis for the support period (Annex VII(4))</span><textarea className="rs-textarea" name="rationale" defaultValue={policy?.rationale} placeholder="Expected use time, customer expectations, component vendor support, comparable products…" /></label>
                <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="endDatePublished" defaultChecked={policy?.endDatePublished} /> The end date is published to purchasers (Art 13(19))</label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Recording…">Record support policy</SubmitButton></div>
              </ActionForm>
            ) : (
              <p className="rs-small rs-muted">Support policies are recorded by Security, Admin or Owner roles.</p>
            )}
            {history.length > 1 && (
              <details>
                <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>{history.length - 1} earlier version(s)</summary>
                <ol className="rs-timeline" style={{ marginTop: 8 }}>
                  {history.slice(1).map((h) => <li key={h.id}>{h.supportStart} → {h.supportEnd} · {RULES[h.releaseRule]} · recorded <When date={h.createdAt} /></li>)}
                </ol>
              </details>
            )}
          </div>
        </section>

        <section className="rs-card" aria-labelledby="lifecycle">
          <header><h2 id="lifecycle">Release support status</h2><span className="rs-small rs-muted">{facts.supportTable.filter((s) => s.supported).length} supported</span></header>
          {facts.supportTable.length === 0 ? (
            <div className="rs-empty">No releases yet.</div>
          ) : (
            <table className="rs-table stack">
              <thead><tr><th>Release</th><th>Status</th><th>Support end</th>{approve && <th>Override</th>}</tr></thead>
              <tbody>
                {facts.supportTable.map((r) => (
                  <tr key={r.id}>
                    <td data-label="Release"><Link className="rs-link rs-mono" href={`${base}/releases/${r.id}`}>{r.version}</Link></td>
                    <td data-label="Status"><span className={`rs-chip ${r.supported ? "ok" : ""}`}>{r.supported ? "Supported" : "Not supported"}</span><div className="rs-small rs-muted">{r.reason}</div></td>
                    <td data-label="Support end" className="rs-mono">{r.supportEnd ?? "—"}</td>
                    {approve && (
                      <td data-label="Override">
                        <ActionForm action={releaseSupportAction.bind(null, slug, r.id)} className="rs-row">
                          <input className="rs-input" type="date" name="supportEnd" aria-label={`Support end for ${r.version}`} style={{ width: 150, height: 28 }} />
                          <SubmitButton className="rs-btn sm" pendingLabel="…">Set</SubmitButton>
                        </ActionForm>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <section className="rs-card" aria-labelledby="variants">
          <header><h2 id="variants">Variants</h2></header>
          <div className="rs-body rs-stack">
            {variants.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>No variants. Add editions, SKUs or hardware revisions that share this product&apos;s evidence.</p>}
            {variants.map((v) => <div key={v.id} className="rs-small"><strong style={{ fontWeight: 600 }}>{v.name}</strong> {v.hardware && <span className="rs-chip">hardware</span>} <span className="rs-muted">{v.description}</span></div>)}
            {write && (
              <ActionForm action={variantAction.bind(null, slug, product.id)} resetOnSuccess className="rs-row">
                <input className="rs-input" name="name" placeholder="Variant name" required aria-label="Variant name" style={{ flex: 1, minWidth: 160 }} />
                <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="hardware" /> Hardware</label>
                <SubmitButton className="rs-btn sm" pendingLabel="…">Add</SubmitButton>
              </ActionForm>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
