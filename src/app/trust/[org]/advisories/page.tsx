import { notFound } from "next/navigation";
import { publicOrganization } from "@/server/services/disclosure";
import { publicAdvisories } from "@/server/services/advisories";
import { csafFileName } from "@/server/compliance/csaf";

export async function generateMetadata({ params }: { params: Promise<{ org: string }> }) {
  const org = await publicOrganization((await params).org);
  return { title: org ? `Avisos de seguridad — ${org.name}` : "Security advisories" };
}

type J = Record<string, unknown>;

export default async function PublicAdvisories({ params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  const org = await publicOrganization(slug);
  if (!org) notFound();
  const list = await publicAdvisories(org.id);
  return (
    <div className="rs-stack">
      <h1 className="rs-h1">Avisos de seguridad / Security advisories</h1>
      <p className="rs-sub">
        Machine-readable CSAF 2.0: <a className="rs-link" href={`/trust/${slug}/csaf/provider-metadata.json`}>provider-metadata.json</a>
      </p>
      {list.length === 0 && <p className="rs-small rs-muted">No hay avisos publicados. / No advisories published.</p>}
      {list.map((a) => {
        const vulns = ((a.document.vulnerabilities as J[]) ?? []).map((v) => String(v.cve ?? ((v.ids as J[])?.[0]?.text ?? "")));
        const notes = ((a.document.document as J).notes as J[]) ?? [];
        const year = new Date(a.initial ?? a.current ?? 0).getUTCFullYear();
        return (
          <section key={a.trackingId} className="rs-card pad rs-stack" style={{ gap: 6 }}>
            <h2 className="rs-h2" style={{ margin: 0 }}>{a.title}</h2>
            <span className="rs-small rs-muted">
              <span className="rs-mono">{a.trackingId}</span> · v{a.version} · {a.status} · {a.current ? new Date(a.current).toISOString().slice(0, 10) : ""} · {vulns.join(", ")}
            </span>
            {notes[0] && <p className="rs-small" style={{ margin: 0, color: "inherit" }}>{String(notes[0].text)}</p>}
            <a className="rs-link rs-small" href={`/trust/${slug}/csaf/white/${year}/${csafFileName(a.trackingId)}`}>CSAF JSON</a>
          </section>
        );
      })}
    </div>
  );
}
