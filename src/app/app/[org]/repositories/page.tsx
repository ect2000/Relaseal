import Link from "next/link";
import { and, eq, inArray, isNull } from "drizzle-orm";
import { RefreshCw } from "lucide-react";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products, providerConnections } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { listDiscovered, pendingCounts } from "@/server/services/discovery";
import { providerMeta } from "@/server/providers/registry";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { ImportTable, type Row } from "./import-table";
import { bulkRepositoriesAction, discoverNowAction } from "./actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Repositories" };

const TABS = [
  ["pending", "New"],
  ["imported", "Imported"],
  ["ignored", "Ignored"],
  ["all", "All"],
] as const;

export default async function Repositories({
  params,
  searchParams,
}: {
  params: Promise<{ org: string }>;
  searchParams: Promise<{ connection?: string; status?: string; q?: string; connected?: string; discovering?: string }>;
}) {
  const t = await getT();
  const { org: slug } = await params;
  const sp = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const base = `/app/${slug}`;
  const status = TABS.some(([k]) => k === sp.status) ? sp.status! : "pending";
  const q = (sp.q ?? "").slice(0, 100);

  const [connections, productList, pending] = await Promise.all([
    withOrg(ctx.org.id, (tx) =>
      tx
        .select({
          id: providerConnections.id,
          provider: providerConnections.provider,
          mode: providerConnections.mode,
          displayName: providerConnections.displayName,
          lastDiscoveredAt: providerConnections.lastDiscoveredAt,
          discoverError: providerConnections.discoverError,
          autoImport: providerConnections.autoImport,
          autoDiscover: providerConnections.autoDiscover,
        })
        .from(providerConnections)
        .where(and(eq(providerConnections.status, "active"), inArray(providerConnections.mode, ["token", "oauth", "github_app"])))
        .orderBy(providerConnections.createdAt),
    ),
    withOrg(ctx.org.id, (tx) => tx.select({ id: products.id, name: products.name }).from(products).where(isNull(products.archivedAt)).orderBy(products.name)),
    pendingCounts(ctx.org.id),
  ]);
  const connectionId = connections.some((c) => c.id === sp.connection) ? sp.connection! : "";
  const discovered = connections.length ? await listDiscovered(ctx.org.id, { connectionId: connectionId || null, status, q }) : [];
  const names = new Map(connections.map((c) => [c.id, c.displayName]));
  const rows: Row[] = discovered.map((d) => ({
    id: d.id,
    fullName: d.fullName,
    htmlUrl: d.htmlUrl,
    isPrivate: d.isPrivate,
    status: d.status,
    connection: names.get(d.connectionId) ?? "—",
    firstSeen: d.firstSeenAt.toISOString().slice(0, 10),
    productHref: d.productSlug ? `${base}/products/${d.productSlug}` : null,
    productName: d.productName,
  }));
  const qs = (patch: Record<string, string>) => {
    const p = new URLSearchParams({ ...(connectionId ? { connection: connectionId } : {}), ...(q ? { q } : {}), status, ...patch });
    for (const [k, v] of [...p.entries()]) if (!v) p.delete(k);
    return `${base}/repositories?${p}`;
  };
  const connected = connections.find((c) => c.id === sp.connection);

  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Repositories")}</h1>
          <p className="rs-sub">{t("Everything your integrations can see. Import with one click — each repository becomes a product, or join several into one.")}</p>
        </div>
        {manage && <Link className="rs-btn" href={`${base}/settings#integrations`}>{t("Connect a code host")}</Link>}
      </div>

      {sp.connected === "1" && connected && (
        <p className="rs-alert ok">
          {connected.displayName} is connected.{" "}
          {sp.discovering === "1" ? "Listing its repositories in the background — refresh in a moment." : `Found ${pending.get(connected.id) ?? 0} repositories to import.`}
        </p>
      )}

      {connections.length === 0 ? (
        <section className="rs-card pad rs-stack" style={{ maxWidth: 720 }}>
          <h2 className="rs-h2" style={{ margin: 0 }}>{t("No integrations yet")}</h2>
          <p className="rs-small rs-muted" style={{ margin: 0 }}>
            Connect GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo or GitHub once. Relaseal lists every repository the connection can see, keeps
            looking for new ones, and lets you import them here in one click.
          </p>
          {manage ? (
            <p style={{ margin: 0 }}><Link className="rs-btn primary" href={`${base}/settings#integrations`}>{t("Connect a code host")}</Link></p>
          ) : (
            <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Ask an admin to connect your code host.")}</p>
          )}
        </section>
      ) : (
        <>
          <div className="rs-grid cols-3">
            {connections.map((c) => (
              <div key={c.id} className="rs-card pad rs-stack" style={{ gap: 6 }}>
                <div className="rs-row" style={{ justifyContent: "space-between", flexWrap: "nowrap" }}>
                  <Link className="rs-link" href={qs({ connection: c.id, status: "pending" })} style={{ minWidth: 0 }}>{c.displayName}</Link>
                  {(pending.get(c.id) ?? 0) > 0 && <span className="rs-chip info">{pending.get(c.id)} new</span>}
                </div>
                <span className="rs-small rs-muted">
                  {c.mode === "github_app" ? "GitHub App" : (providerMeta(c.provider)?.label ?? c.provider)} · {c.autoDiscover ? (c.autoImport ? "imports new repositories automatically" : "checks for new repositories every 6 h") : "discovery paused"}
                </span>
                <span className="rs-small rs-muted">{t("Last checked")} <When date={c.lastDiscoveredAt} time /></span>
                {c.discoverError && <p className="rs-alert error" style={{ margin: 0 }}>{c.discoverError}</p>}
                {manage && (
                  <ActionForm action={discoverNowAction.bind(null, slug, c.id)} className="rs-row">
                    <SubmitButton className="rs-btn sm ghost" pendingLabel={t("Checking…")}><RefreshCw size={12} /> {t("Check now")}</SubmitButton>
                  </ActionForm>
                )}
              </div>
            ))}
          </div>

          <div className="rs-row" style={{ justifyContent: "space-between" }}>
            <nav className="rs-tabs" aria-label={t("Status")}>
              {TABS.map(([k, label]) => (
                <Link key={k} href={qs({ status: k })} aria-current={status === k ? "page" : undefined} className={status === k ? "active" : undefined}>
                  {label}
                </Link>
              ))}
            </nav>
            <form method="get" className="rs-row" style={{ flexWrap: "nowrap" }}>
              <input type="hidden" name="status" value={status} />
              <select className="rs-select" name="connection" defaultValue={connectionId} aria-label={t("Integration")} style={{ maxWidth: 220 }}>
                <option value="">{t("All integrations")}</option>
                {connections.map((c) => <option key={c.id} value={c.id}>{c.displayName}</option>)}
              </select>
              <input className="rs-input" name="q" defaultValue={q} placeholder={t("Filter by name")} aria-label={t("Filter by name")} style={{ width: 160 }} />
              <button className="rs-btn sm" type="submit">{t("Filter")}</button>
            </form>
          </div>

          <ImportTable
            key={`${status}-${connectionId}-${q}`}
            rows={rows}
            products={productList}
            action={bulkRepositoriesAction.bind(null, slug)}
            canManage={manage}
            status={status}
            connectionId={connectionId}
            q={q}
          />
          {!manage && <p className="rs-small rs-muted">{t("Only admins import repositories, because integrations can reach private code.")}</p>}
        </>
      )}
    </div>
  );
}
