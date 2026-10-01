import Link from "next/link";
import { notFound } from "next/navigation";
import { Download, FileJson, Printer, ShieldCheck } from "lucide-react";
import { eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { products, releases } from "@/server/db/schema";
import { withOrg } from "@/server/db/client";
import { loadPassport } from "@/server/services/passport";
import { listMembers } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import { ApprovalChip, Ring, Sha, When, ExternalLink } from "@/components/app/bits";
import { CopyButton } from "@/components/app/forms";
import { OverviewTab, ComponentsTab, VulnerabilitiesTab, EvidenceTab, ChangesTab, GovernanceTab, AuditTab } from "./tabs";

const TABS = [
  ["overview", "Overview"],
  ["components", "Components"],
  ["vulnerabilities", "Vulnerabilities"],
  ["evidence", "Evidence"],
  ["changes", "Changes"],
  ["governance", "Risk & approval"],
  ["audit", "Audit trail"],
] as const;
type Tab = (typeof TABS)[number][0];

export async function generateMetadata({ params }: { params: Promise<{ org: string; release: string }> }) {
  const { org, release } = await params;
  if (!/^[0-9a-f-]{36}$/i.test(release)) return { title: "Release" };
  const ctx = await requireOrg(org);
  const [row] = await withOrg(ctx.org.id, (tx) =>
    tx.select({ version: releases.version, product: products.name }).from(releases).innerJoin(products, eq(products.id, releases.productId)).where(eq(releases.id, release)),
  );
  return { title: row ? `${row.product} ${row.version}` : "Release" };
}

export default async function ReleasePassportPage({
  params,
  searchParams,
}: {
  params: Promise<{ org: string; product: string; release: string }>;
  searchParams: Promise<Record<string, string | undefined>>;
}) {
  const { org: slug, product: productSlug, release: releaseId } = await params;
  const sp = await searchParams;
  const tab: Tab = (TABS.find(([k]) => k === sp.tab)?.[0] ?? "overview") as Tab;
  const ctx = await requireOrg(slug);
  if (!/^[0-9a-f-]{36}$/i.test(releaseId)) notFound();
  const p = await withOrg(ctx.org.id, async (tx) => {
    try {
      return await loadPassport(tx, releaseId);
    } catch (e) {
      if (e instanceof ServiceError && e.code === "not_found") return null;
      throw e;
    }
  });
  if (!p || p.product.slug !== productSlug) notFound();
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const base = `/app/${slug}/products/${p.product.slug}/releases/${p.release.id}`;
  const pending = p.findings.filter((f) => f.status === "OPEN" || f.status === "UNDER_REVIEW").length;
  const counts: Partial<Record<Tab, number>> = {
    components: p.sboms.find((s) => s.status === "parsed")?.componentCount,
    vulnerabilities: p.findings.length,
    evidence: p.evidence.length,
  };
  const commitUrl = p.repository?.htmlUrl && p.release.commitSha ? `${p.repository.htmlUrl}/commit/${p.release.commitSha}` : null;

  return (
    <div>
      <nav className="rs-crumbs" aria-label="Breadcrumb" style={{ marginBottom: 14 }}>
        <Link href={`/app/${slug}/products`}>Products</Link>
        <span aria-hidden>/</span>
        <Link href={`/app/${slug}/products/${p.product.slug}`}>{p.product.name}</Link>
        <span aria-hidden>/</span>
        <span aria-current="page">{p.release.version}</span>
      </nav>

      <section className="rs-passport-head" aria-label="Release Passport summary">
        <div style={{ minWidth: 0 }}>
          <span className="rs-eyebrow">Release Passport · {p.product.name}</span>
          <h1>{p.release.version}</h1>
          <div className="rs-row rs-small" style={{ gap: 14 }}>
            <ApprovalChip approval={p.approvals[0]} digest={p.digest} />
            {pending > 0 && <span className="rs-chip warn">{pending} finding(s) need review</span>}
            {p.release.isPrerelease && <span className="rs-chip">pre-release</span>}
            <span className="rs-muted">
              {p.repository ? <ExternalLink href={p.repository.htmlUrl}>{p.repository.fullName}</ExternalLink> : "Manual release"}
            </span>
            <span className="rs-muted">commit <Sha value={p.release.commitSha} href={commitUrl} /></span>
            <span className="rs-muted">published <When date={p.release.publishedAt} /></span>
          </div>
          <div className="rs-digest" style={{ marginTop: 12 }}>
            <span>digest</span>
            <code title={p.digest}>{p.digest}</code>
            <CopyButton value={p.digest} />
          </div>
        </div>
        <div className="rs-stack" style={{ justifyItems: "end", gap: 12 }}>
          <div className="rs-meter">
            <div style={{ textAlign: "right" }}>
              <div className="rs-small">Evidence completeness</div>
              <div className="rs-small rs-muted">{p.completeness.complete} of {p.completeness.required} requirements</div>
            </div>
            <Ring percent={p.completeness.percent} />
          </div>
          <div className="rs-row" style={{ gap: 6 }}>
            <a className="rs-btn sm" href={`${base}/export?format=json`}><FileJson size={13} /> JSON</a>
            <a className="rs-btn sm" href={`${base}/export?format=vex`}><ShieldCheck size={13} /> VEX</a>
            <a className="rs-btn sm" href={`${base}/export?format=sbom`}><Download size={13} /> SBOM</a>
            <Link className="rs-btn sm" href={`${base}/report`}><Printer size={13} /> Report</Link>
          </div>
        </div>
      </section>

      <nav className="rs-tabs" aria-label="Passport sections">
        {TABS.map(([key, label]) => (
          <Link key={key} href={key === "overview" ? base : `${base}?tab=${key}`} aria-current={tab === key ? "page" : undefined} scroll={false}>
            {label}
            {counts[key] !== undefined && <span className="count">{counts[key]}</span>}
          </Link>
        ))}
      </nav>

      {tab === "overview" && <OverviewTab p={p} ctx={ctx} base={base} />}
      {tab === "components" && <ComponentsTab p={p} ctx={ctx} base={base} q={sp.q} page={Number(sp.page) || 1} />}
      {tab === "vulnerabilities" && <VulnerabilitiesTab p={p} ctx={ctx} members={members} />}
      {tab === "evidence" && <EvidenceTab p={p} />}
      {tab === "changes" && <ChangesTab p={p} ctx={ctx} />}
      {tab === "governance" && <GovernanceTab p={p} ctx={ctx} members={members} />}
      {tab === "audit" && <AuditTab p={p} ctx={ctx} members={members} />}
    </div>
  );
}
