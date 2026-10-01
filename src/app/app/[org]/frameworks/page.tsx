import { requireOrg } from "@/server/auth/guard";
import { FRAMEWORKS } from "@/server/services/compliance";
import { CONTROLS } from "@/server/compliance/controls";

export const metadata = { title: "Frameworks" };

const RULE_LABEL: Record<string, string> = {
  latest_release_evidence: "Release evidence",
  latest_release_item: "Release passport item",
  supported_releases_evidence: "Supported releases",
  product_field: "Product profile",
  support_policy: "Support policy",
  risk_register: "Risk register",
  technical_file: "Technical file",
  document: "Attached document",
  scope_assessment: "Scope assessment",
  incident_readiness: "Incident workflow",
  manual: "Reviewer-linked evidence",
};

export default async function Frameworks({ params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  await requireOrg(slug);
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Frameworks</h1>
          <p className="rs-sub" style={{ maxWidth: 820 }}>
            Evidence is collected once into the product evidence graph. Framework-independent controls evaluate that evidence; each framework maps its
            requirements onto the same controls. Adding a framework adds requirements and mappings — not new evidence collection.
          </p>
        </div>
      </div>
      <section className="rs-card" aria-labelledby="fw">
        <header><h2 id="fw">Available frameworks</h2></header>
        <table className="rs-table stack">
          <thead><tr><th>Framework</th><th>Version</th><th className="num">Requirements</th><th>Source consulted</th></tr></thead>
          <tbody>
            {FRAMEWORKS.map(({ def, requirements }) => (
              <tr key={def.id}>
                <td data-label="Framework"><a className="rs-link" href={def.officialUrl} target="_blank" rel="noreferrer noopener">{def.name}</a><div className="rs-small rs-muted">{def.officialTitle}</div></td>
                <td data-label="Version">{def.version}</td>
                <td data-label="Requirements" className="num">{requirements.length}</td>
                <td data-label="Source consulted" className="rs-mono">{def.sourceConsulted}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="rs-small rs-muted" style={{ padding: "0 16px 14px", margin: 0 }}>
          Further frameworks (for example IEC 62443-4-1 secure development evidence) are added when a customer needs them; none is implemented yet.
        </p>
      </section>
      <section className="rs-card" aria-labelledby="ctl">
        <header><h2 id="ctl">Controls ({CONTROLS.length}) and the requirements they support</h2></header>
        <table className="rs-table stack">
          <thead><tr><th>Control</th><th>Evidence source</th><th>Requirements</th></tr></thead>
          <tbody>
            {CONTROLS.map((c) => (
              <tr key={c.id}>
                <td data-label="Control"><strong style={{ fontWeight: 600 }}>{c.title}</strong><div className="rs-small rs-muted">{c.description}</div></td>
                <td data-label="Evidence">{RULE_LABEL[c.rule.kind]}{c.freshnessDays ? <div className="rs-small rs-muted">fresh within {c.freshnessDays} days</div> : null}</td>
                <td data-label="Requirements" className="rs-mono rs-small">{c.requirements.join(" · ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
