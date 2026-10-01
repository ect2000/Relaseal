import Link from "next/link";
import { notFound } from "next/navigation";
import { eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { releases } from "@/server/db/schema";
import { getProductBySlug } from "@/server/services/products";
import { releaseDiff } from "@/server/services/exports";
import { sortReleases } from "@/server/domain/versions";
import { ServiceError } from "@/server/services/core";
import { DiffView } from "../releases/[release]/tabs";

export const metadata = { title: "Release diff" };

export default async function DiffPage({
  params,
  searchParams,
}: {
  params: Promise<{ org: string; product: string }>;
  searchParams: Promise<{ from?: string; to?: string }>;
}) {
  const { org: slug, product: productSlug } = await params;
  const { from, to } = await searchParams;
  const ctx = await requireOrg(slug);
  const data = await withOrg(ctx.org.id, async (tx) => {
    try {
      const product = await getProductBySlug(tx, productSlug);
      const list = sortReleases(
        await tx.select({ id: releases.id, version: releases.version, publishedAt: releases.publishedAt }).from(releases).where(eq(releases.productId, product.id)),
      );
      const ok = (v?: string) => !!v && list.some((r) => r.id === v);
      const fromId = ok(from) ? from! : list[1]?.id;
      const toId = ok(to) ? to! : list[0]?.id;
      if (!fromId || !toId) return { product, list, result: null };
      return { product, list, result: await releaseDiff(tx, fromId, toId) };
    } catch (e) {
      if (e instanceof ServiceError && e.code === "not_found") return null;
      throw e;
    }
  });
  if (!data) notFound();
  const { product, list, result } = data;
  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb">
        <Link href={`/app/${slug}/products`}>Products</Link>
        <span aria-hidden>/</span>
        <Link href={`/app/${slug}/products/${product.slug}`}>{product.name}</Link>
        <span aria-hidden>/</span>
        <span aria-current="page">Diff</span>
      </nav>
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Release diff</h1>
          <p className="rs-sub">What changed between two releases: components, vulnerabilities, decisions, checks and evidence.</p>
        </div>
        <form className="rs-row" action="">
          <label className="rs-field">
            <span>From</span>
            <select className="rs-select" name="from" defaultValue={result?.from.release.id}>
              {list.map((r) => <option key={r.id} value={r.id}>{r.version}</option>)}
            </select>
          </label>
          <label className="rs-field">
            <span>To</span>
            <select className="rs-select" name="to" defaultValue={result?.to.release.id}>
              {list.map((r) => <option key={r.id} value={r.id}>{r.version}</option>)}
            </select>
          </label>
          <button className="rs-btn" type="submit" style={{ alignSelf: "end" }}>Compare</button>
        </form>
      </div>
      {result ? (
        <DiffView diff={result.diff} fromVersion={result.from.release.version} toVersion={result.to.release.version} commits={null} />
      ) : (
        <div className="rs-card rs-empty"><strong>Need two releases</strong>This product has fewer than two releases.</div>
      )}
      {result && <p className="rs-small rs-muted">Commit lists are shown on each release&apos;s Changes tab, fetched live from the repository.</p>}
    </div>
  );
}
