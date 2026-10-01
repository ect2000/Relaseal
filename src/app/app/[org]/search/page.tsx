import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { search } from "@/server/services/queries";
import { Severity, Sha } from "@/components/app/bits";

export const metadata = { title: "Search" };

export default async function Search({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ q?: string }> }) {
  const { org: slug } = await params;
  const { q = "" } = await searchParams;
  const ctx = await requireOrg(slug);
  const r = await withOrg(ctx.org.id, (tx) => search(tx, q));
  const none = r && !r.productHits.length && !r.releaseHits.length && !r.vulnHits.length && !r.componentHits.length;
  return (
    <div className="rs-stack">
      <h1 className="rs-h1">Search</h1>
      <form action="" role="search" className="rs-row">
        <label className="sr-only" htmlFor="sq">Query</label>
        <input id="sq" className="rs-input" name="q" defaultValue={q} placeholder="log4j, CVE-2021-44228, v4.2.0, f83ac21…" style={{ maxWidth: 420 }} />
        <button className="rs-btn" type="submit">Search</button>
      </form>
      {!r && <p className="rs-sub">Search products, releases, commit SHAs, components and vulnerabilities (at least 2 characters).</p>}
      {none && <div className="rs-card rs-empty"><strong>No results for “{q}”</strong></div>}
      {r && r.productHits.length > 0 && (
        <section className="rs-card">
          <header><h2>Products</h2></header>
          <table className="rs-table"><tbody>
            {r.productHits.map((p) => <tr key={p.slug}><td><Link className="rs-link" href={`/app/${slug}/products/${p.slug}`}>{p.name}</Link></td></tr>)}
          </tbody></table>
        </section>
      )}
      {r && r.releaseHits.length > 0 && (
        <section className="rs-card">
          <header><h2>Releases</h2></header>
          <table className="rs-table"><tbody>
            {r.releaseHits.map((x) => (
              <tr key={x.id}>
                <td><Link className="rs-link rs-mono" href={`/app/${slug}/products/${x.productSlug}/releases/${x.id}`}>{x.version}</Link></td>
                <td>{x.productName}</td>
                <td><Sha value={x.commitSha} /></td>
              </tr>
            ))}
          </tbody></table>
        </section>
      )}
      {r && r.vulnHits.length > 0 && (
        <section className="rs-card">
          <header><h2>Vulnerabilities</h2></header>
          <table className="rs-table"><tbody>
            {r.vulnHits.map((v) => (
              <tr key={v.id}>
                <td><Severity value={v.severity} /></td>
                <td><Link className="rs-link rs-mono" href={`/app/${slug}/vulnerabilities?q=${encodeURIComponent(v.id)}`}>{v.id}</Link></td>
                <td className="rs-muted rs-mono">{v.aliases.slice(0, 3).join(" ")}</td>
              </tr>
            ))}
          </tbody></table>
        </section>
      )}
      {r && r.componentHits.length > 0 && (
        <section className="rs-card">
          <header><h2>Releases containing matching components</h2></header>
          <table className="rs-table stack">
            <thead><tr><th>Component</th><th>Product</th><th>Release</th></tr></thead>
            <tbody>
              {r.componentHits.map((c, i) => (
                <tr key={i}>
                  <td data-label="Component" className="rs-mono">{c.component}@{c.componentVersion}</td>
                  <td data-label="Product">{c.productName}</td>
                  <td data-label="Release">
                    <Link className="rs-link rs-mono" href={`/app/${slug}/products/${c.productSlug}/releases/${c.releaseId}?tab=components&q=${encodeURIComponent(c.component)}`}>{c.version}</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}
    </div>
  );
}
