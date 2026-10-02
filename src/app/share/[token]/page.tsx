import { notFound } from "next/navigation";
import { productConfigured } from "@/server/env";
import { shareView } from "@/server/services/share-view";
import { renderDeclaration } from "@/server/compliance/declaration";
import { STATUS_LABEL } from "@/server/domain/vex";
import "../../app/product.css";

export const metadata = { title: "Release evidence", robots: { index: false, follow: false } };
export const dynamic = "force-dynamic";

const STATE: Record<string, string> = { complete: "ok", attention: "warn", missing: "" };

export default async function SharedPassport({ params, searchParams }: { params: Promise<{ token: string }>; searchParams: Promise<{ lang?: string }> }) {
  if (!productConfigured()) notFound();
  const { token } = await params;
  const lang = (await searchParams).lang === "en" ? "en" : "es";
  const v = await shareView(token);
  if (!v) notFound();
  const { passport: p, link, org } = v;
  const approved = p.approvals[0]?.decision === "approved" && p.approvals[0].passportDigest === p.digest;
  const counts = p.findings.reduce<Record<string, number>>((m, f) => ((m[f.status] = (m[f.status] ?? 0) + 1), m), {});
  const dl = (kind: string) => `/share/${token}/download?kind=${kind}`;
  const d = v.declaration ? renderDeclaration(lang, v.declaration.content) : null;
  return (
    <div style={{ maxWidth: 900, margin: "0 auto", padding: "24px 16px 64px", minHeight: "100vh" }} className="rs-stack">
      <header className="rs-stack" style={{ gap: 4 }}>
        <span className="rs-eyebrow">{org} · shared with {link.label}</span>
        <h1 className="rs-h1" style={{ margin: 0 }}>{p.product.name} <span className="rs-mono">{p.release.version}</span></h1>
        <p className="rs-sub" style={{ margin: 0 }}>
          Release Passport · {p.release.commitSha ? <span className="rs-mono">commit {p.release.commitSha.slice(0, 12)}</span> : "manual release"} ·{" "}
          {approved ? <span className="rs-chip ok">approved at this exact evidence</span> : <span className="rs-chip">not approved</span>}
        </p>
        <p className="rs-small rs-muted rs-break" style={{ margin: 0 }}>Passport digest {p.digest}</p>
      </header>

      <section className="rs-card" aria-labelledby="ev">
        <header><h2 id="ev">Evidence completeness: {p.completeness.percent}%</h2><span className="rs-small rs-muted">{p.completeness.complete} of {p.completeness.required} requirements</span></header>
        <table className="rs-table stack">
          <tbody>
            {p.completeness.items.map((i) => (
              <tr key={i.key}>
                <td data-label="Requirement">{i.label}</td>
                <td data-label="State"><span className={`rs-chip ${STATE[i.state]}`}>{i.state}</span></td>
                <td data-label="Detail" className="rs-small rs-muted">{i.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="rs-small rs-muted" style={{ padding: "0 16px 12px", margin: 0 }}>A technical measure of recorded evidence, not a compliance score or certification.</p>
      </section>

      <section className="rs-card pad" aria-labelledby="vul">
        <h2 className="rs-h2" id="vul">Known vulnerabilities</h2>
        {p.findings.length === 0 ? (
          <p className="rs-small" style={{ margin: 0 }}>{p.latestScan?.status === "completed" ? "No known vulnerabilities at the last scan." : "No vulnerability scan recorded."}</p>
        ) : (
          <p className="rs-small" style={{ margin: 0 }}>
            {p.findings.length} finding(s): {Object.entries(counts).map(([s, n]) => `${n} ${STATUS_LABEL[s as keyof typeof STATUS_LABEL].toLowerCase()}`).join(", ")}. The VEX document has the vendor assessment of each one.
          </p>
        )}
      </section>

      <section className="rs-card pad rs-stack" style={{ gap: 8 }} aria-labelledby="dl">
        <h2 className="rs-h2" id="dl" style={{ margin: 0 }}>Documents</h2>
        <div className="rs-row">
          <a className="rs-btn" href={dl("passport")}>Passport (JSON)</a>
          {link.includeSbom && p.sboms.some((s) => s.status === "parsed") && <a className="rs-btn" href={dl("sbom")}>SBOM</a>}
          {link.includeVex && <a className="rs-btn" href={dl("vex")}>VEX (CycloneDX)</a>}
        </div>
        {v.advisories.length > 0 && (
          <ul className="rs-small" style={{ margin: 0, paddingLeft: 18 }}>
            {v.advisories.map((a) => (
              <li key={a.id}>
                {a.title} <span className="rs-mono">{a.trackingId}</span> v{a.version} — <a className="rs-link" href={`${dl("csaf")}&advisory=${a.id}`}>CSAF</a>
              </li>
            ))}
          </ul>
        )}
      </section>

      {d && (
        <section className="rs-card pad" aria-labelledby="doc" lang={lang}>
          <div className="rs-row" style={{ justifyContent: "space-between" }}>
            <h2 className="rs-h2" id="doc" style={{ margin: 0 }}>{d.title}</h2>
            <a className="rs-link rs-small" href={`?lang=${lang === "es" ? "en" : "es"}`}>{lang === "es" ? "English" : "Español"}</a>
          </div>
          {d.lines.map((l) => (
            <p key={l.n} className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap" }}><strong>{l.n}. {l.heading}</strong><br />{l.text}</p>
          ))}
          <p className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap" }}>{d.signature}</p>
          <p className="rs-small rs-muted rs-break" style={{ margin: 0 }}>Approved revision {v.declaration!.digest}</p>
        </section>
      )}
      <p className="rs-small rs-muted">
        Shared through Relaseal{link.expiresAt ? ` · link valid until ${link.expiresAt.toISOString().slice(0, 10)}` : ""}. Digests let you verify that the documents have not changed.
      </p>
    </div>
  );
}
