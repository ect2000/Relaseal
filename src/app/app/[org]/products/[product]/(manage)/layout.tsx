import Link from "next/link";
import { notFound } from "next/navigation";
import { and, eq, isNull } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products } from "@/server/db/schema";
import { SubNav } from "@/components/app/subnav";
import { TYPE_LABEL } from "@/components/app/labels";

export default async function ProductLayout({ children, params }: { children: React.ReactNode; params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const [product] = await withOrg(ctx.org.id, (tx) =>
    tx.select({ name: products.name, type: products.productType, slug: products.slug }).from(products).where(and(eq(products.slug, productSlug), isNull(products.archivedAt))),
  );
  if (!product) notFound();
  const base = `/app/${slug}/products/${product.slug}`;
  return (
    <div className="rs-stack" style={{ gap: 0 }}>
      <nav className="rs-crumbs" aria-label="Breadcrumb" style={{ marginBottom: 10 }}>
        <Link href={`/app/${slug}/products`}>Products</Link>
        <span aria-hidden>/</span>
        <span aria-current="page">{product.name}</span>
      </nav>
      <h1 className="rs-h1">{product.name}</h1>
      <p className="rs-sub" style={{ marginBottom: 16 }}>{TYPE_LABEL[product.type] ?? product.type}</p>
      <SubNav
        label="Product sections"
        items={[
          { href: base, label: "Releases", exact: true },
          { href: `${base}/profile`, label: "Profile & support" },
          { href: `${base}/scope`, label: "Scope" },
          { href: `${base}/compliance`, label: "Compliance map" },
          { href: `${base}/risks`, label: "Risks" },
          { href: `${base}/technical-file`, label: "Technical file" },
          { href: `${base}/declaration`, label: "EU declaration" },
          { href: `${base}/diff`, label: "Diff" },
        ]}
      />
      {children}
    </div>
  );
}
