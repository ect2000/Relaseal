import Link from "next/link";
import { Plus } from "lucide-react";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { countProducts, listProducts } from "@/server/services/products";
import { Pager, pageOf } from "@/components/app/pager";
import { can } from "@/server/domain/roles";
import { When } from "@/components/app/bits";
import { TYPE_LABEL } from "@/components/app/labels";

export const metadata = { title: "Products" };



export default async function Products({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ q?: string; page?: string }> }) {
  const { org: slug } = await params;
  const sp = await searchParams;
  const q = sp.q?.trim().slice(0, 100) || undefined;
  const page = pageOf(sp.page);
  const ctx = await requireOrg(slug);
  const { rows, total } = await withOrg(ctx.org.id, async (tx) => ({ rows: await listProducts(tx, { q, page, pageSize: 50 }), total: await countProducts(tx, q) }));
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Products</h1>
          <p className="rs-sub">Products with digital elements you ship, and their release history.</p>
        </div>
        {can(ctx.role, "product.write") && (
          <Link className="rs-btn primary" href={`/app/${slug}/products/new`}><Plus size={14} /> Add product</Link>
        )}
      </div>
      {(total > 50 || q) && (
        <form className="rs-row" method="get">
          <input className="rs-input" name="q" defaultValue={q ?? ""} placeholder="Filter products" aria-label="Filter products" style={{ maxWidth: 260 }} />
          <button className="rs-btn sm" type="submit">Filter</button>
        </form>
      )}
      <section className="rs-card">
        {rows.length === 0 ? (
          <div className="rs-empty"><strong>No products yet</strong>Add the first product to start collecting release evidence.</div>
        ) : (
          <table className="rs-table stack">
            <thead><tr><th>Product</th><th>Type</th><th className="num">Releases</th><th>Created</th></tr></thead>
            <tbody>
              {rows.map((p) => (
                <tr key={p.id}>
                  <td data-label="Product"><Link className="rs-link" href={`/app/${slug}/products/${p.slug}`}>{p.name}</Link>{p.description && <div className="rs-small rs-muted">{p.description}</div>}</td>
                  <td data-label="Type">{TYPE_LABEL[p.productType] ?? p.productType}</td>
                  <td data-label="Releases" className="num">{p.releaseCount}</td>
                  <td data-label="Created"><When date={p.createdAt} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <Pager base={`/app/${slug}/products`} params={{ q }} page={page} pageSize={50} total={total} />
    </div>
  );
}
