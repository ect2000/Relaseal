import Link from "next/link";
import { notFound } from "next/navigation";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { loadPassport } from "@/server/services/passport";
import { listMembers } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import { STATUS_LABEL } from "@/server/domain/vex";
import { EVIDENCE_TYPE_LABEL } from "@/components/app/labels";
import { PrintButton } from "@/components/app/print-button";

export const metadata = { title: "Release Passport report" };

const iso = (d: Date | null | undefined) => (d ? d.toISOString().replace("T", " ").slice(0, 16) + " UTC" : "—");

export default async function Report({ params }: { params: Promise<{ org: string; product: string; release: string }> }) {
  const { org: slug, release } = await params;
  const ctx = await requireOrg(slug);
  if (!/^[0-9a-f-]{36}$/i.test(release)) notFound();
  const p = await withOrg(ctx.org.id, async (tx) => {
    try {
      return await loadPassport(tx, release);
    } catch (e) {
      if (e instanceof ServiceError) return null;
      throw e;
    }
  });
  if (!p) notFound();
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const sbom = p.sboms.find((s) => s.status === "parsed");
  const back = `/app/${slug}/products/${p.product.slug}/releases/${p.release.id}`;
  return (
    <article className="rs-report rs-stack">
      <div className="rs-row rs-noprint" style={{ justifyContent: "space-between" }}>
        <Link className="rs-link rs-small" href={back}>← Back to passport</Link>
        <PrintButton />
      </div>
      <header>
        <p className="rs-eyebrow">Release Passport · {ctx.org.name}</p>
        <h1 className="rs-h1">{p.product.name} {p.release.version}</h1>
        <p className="rs-sub">Generated {iso(new Date())} by {ctx.user.name}. Digest <code className="rs-mono rs-break">{p.digest}</code></p>
      </header>
      <p className="rs-alert info">
        This report is a technical evidence record compiled by Relaseal from the sources listed below. It is not a certificate, a conformity
        assessment or a legal determination of compliance with any regulation.
      </p>

      <section className="rs-card pad">
        <h2 className="rs-h2">Summary</h2>
        <dl className="rs-kv">
          <dt>Repository</dt><dd>{p.repository?.fullName ?? "Manual release"}</dd>
          <dt>Tag / commit</dt><dd className="rs-mono rs-break">{p.release.tagName ?? "—"} / {p.release.commitSha ?? "—"}</dd>
          <dt>Published</dt><dd>{iso(p.release.publishedAt)}</dd>
          <dt>Evidence completeness</dt><dd>{p.completeness.percent}% ({p.completeness.complete} of {p.completeness.required} configured requirements)</dd>
          <dt>Approval</dt>
          <dd>
            {p.approvals[0]?.decision === "approved"
              ? `${p.approvals[0].passportDigest === p.digest ? "Approved at current digest" : "Approved at an earlier digest (stale)"} by ${members.get(p.approvals[0].actorUserId) ?? "former member"}, ${iso(p.approvals[0].createdAt)}`
              : "Not approved"}
          </dd>
        </dl>
      </section>

      <section className="rs-card">
        <header><h2>Evidence requirements</h2></header>
        <table className="rs-table">
          <tbody>
            {p.completeness.items.map((i) => (
              <tr key={i.key}><td>{i.label}</td><td>{i.state}</td><td className="rs-muted">{i.detail}</td></tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="rs-card">
        <header><h2>Build and artifacts</h2></header>
        <table className="rs-table">
          <tbody>
            {p.builds.map((b) => <tr key={b.id}><td>CI run</td><td>{b.name} #{b.runNumber ?? b.externalId}</td><td>{b.conclusion ?? b.status}</td><td className="rs-muted">{iso(b.completedAt)}</td></tr>)}
            {p.artifacts.map((a) => <tr key={a.id}><td>Artifact</td><td>{a.name}</td><td className="rs-mono rs-break" colSpan={2}>{a.hashes.map((h) => `${h.algorithm}:${h.value} (${h.source.replace("_", " ")})`).join("; ") || "no digest"}</td></tr>)}
            {p.checks.map((c) => <tr key={c.id}><td>Check ({c.category})</td><td>{c.name}</td><td>{c.conclusion ?? c.status}</td><td /></tr>)}
          </tbody>
        </table>
      </section>

      <section className="rs-card pad">
        <h2 className="rs-h2">SBOM</h2>
        {sbom ? (
          <p className="rs-small" style={{ margin: 0 }}>
            {sbom.format} {sbom.specVersion} · {sbom.componentCount} components · {sbom.sourceRef} · sha256 <span className="rs-mono rs-break">{sbom.rawSha256}</span>
          </p>
        ) : (
          <p className="rs-small rs-muted">No SBOM attached.</p>
        )}
      </section>

      <section className="rs-card">
        <header><h2>Vulnerabilities ({p.findings.length}) — source {p.latestScan?.provider.toUpperCase() ?? "n/a"}, {iso(p.latestScan?.completedAt)}</h2></header>
        <table className="rs-table">
          <thead><tr><th>ID</th><th>Severity</th><th>Component</th><th>Status</th><th>Decision</th></tr></thead>
          <tbody>
            {p.findings.map((f) => (
              <tr key={f.id}>
                <td className="rs-mono">{f.vulnerabilityId}{f.aliases.length ? <div className="rs-muted">{f.aliases.slice(0, 2).join(", ")}</div> : null}</td>
                <td>{f.severity}</td>
                <td>{f.componentName}@{f.componentVersion}</td>
                <td>{STATUS_LABEL[f.status]}</td>
                <td className="rs-small">
                  {f.decisions[0] ? (
                    <>
                      {f.decisions[0].justification?.replace(/_/g, " ")} {f.decisions[0].impactStatement ?? f.decisions[0].actionStatement}
                      <div className="rs-muted">{members.get(f.decisions[0].actorUserId) ?? "former member"}, {iso(f.decisions[0].createdAt)}</div>
                    </>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {p.riskReviews[0] && (
        <section className="rs-card pad">
          <h2 className="rs-h2">Risk review</h2>
          <p className="rs-small" style={{ whiteSpace: "pre-wrap" }}><strong>{p.riskReviews[0].outcome.replace(/_/g, " ")}</strong> — {p.riskReviews[0].summary}</p>
          <p className="rs-small rs-muted">{members.get(p.riskReviews[0].actorUserId) ?? "former member"}, {iso(p.riskReviews[0].createdAt)}</p>
        </section>
      )}

      <section className="rs-card">
        <header><h2>Evidence ledger ({p.evidence.length})</h2></header>
        <table className="rs-table">
          <thead><tr><th>Type</th><th>Title</th><th>Source</th><th>Captured</th><th>Content hash</th></tr></thead>
          <tbody>
            {p.evidence.map((e) => (
              <tr key={e.id}>
                <td>{EVIDENCE_TYPE_LABEL[e.type]}</td>
                <td>{e.title}</td>
                <td className="rs-muted">{e.source}/{e.externalId.slice(0, 24)}</td>
                <td className="rs-muted">{iso(e.capturedAt)}</td>
                <td className="rs-mono rs-break" style={{ fontSize: 10 }}>{e.contentHash}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <p className="rs-small rs-muted">
        Verify: the digest equals SHA-256 over the canonical JSON of the digest basis included in the JSON export (sorted keys, no whitespace).
      </p>
    </article>
  );
}
