import Link from "next/link";
import { notFound } from "next/navigation";
import { publicOrganization } from "@/server/services/disclosure";
import { policySections, type Lang } from "@/server/compliance/cvd";
import { siteUrl } from "@/lib/site";
import { ReportForm } from "./report-form";
import { reportVulnerabilityAction } from "./actions";

export async function generateMetadata({ params }: { params: Promise<{ org: string }> }) {
  const org = await publicOrganization((await params).org);
  return { title: org ? `Política de divulgación de vulnerabilidades — ${org.name}` : "Security" };
}

export default async function SecurityPolicy({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ lang?: string }> }) {
  const { org: slug } = await params;
  const lang: Lang = (await searchParams).lang === "en" ? "en" : "es";
  const org = await publicOrganization(slug);
  if (!org) notFound();
  const base = `${siteUrl()}/trust/${slug}`;
  const p = org.policy;
  const sections = policySections(lang, org.name, p, { intake: p.intakeEnabled ? `${base}/security#report` : null, advisories: `${base}/advisories` });
  const es = lang === "es";
  return (
    <article className="rs-stack" lang={lang}>
      <div className="rs-row" style={{ justifyContent: "space-between" }}>
        <h1 className="rs-h1" style={{ margin: 0 }}>{es ? "Política de divulgación coordinada de vulnerabilidades" : "Coordinated vulnerability disclosure policy"}</h1>
        <Link className="rs-link rs-small" href={`?lang=${es ? "en" : "es"}`} hrefLang={es ? "en" : "es"}>{es ? "English" : "Español"}</Link>
      </div>
      {sections.map((s) => (
        <section key={s.heading} className="rs-card pad">
          <h2 className="rs-h2">{s.heading}</h2>
          {s.body.length > 1 ? (
            <ul className="rs-small" style={{ margin: 0, paddingLeft: 18, color: "inherit" }}>{s.body.map((b) => <li key={b}>{b}</li>)}</ul>
          ) : (
            <p className="rs-small" style={{ margin: 0, color: "inherit" }}>{s.body[0]}</p>
          )}
        </section>
      ))}
      {p.intakeEnabled && (
        <section className="rs-card pad" id="report" aria-labelledby="report-title">
          <h2 className="rs-h2" id="report-title">{es ? "Informar de una vulnerabilidad" : "Report a vulnerability"}</h2>
          <ReportForm action={reportVulnerabilityAction.bind(null, slug, lang)} products={org.products} lang={lang} />
        </section>
      )}
      <p className="rs-small rs-muted">
        security.txt: <a className="rs-link" href={`/trust/${slug}/security.txt`}>{base}/security.txt</a>
      </p>
    </article>
  );
}
