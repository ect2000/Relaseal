import { Header, Footer, OfficialLink, CTA } from "@/components/ui";
import { milestones, sources } from "@/lib/cra";
export const metadata = {
  title: "Cyber Resilience Act for Software Manufacturers",
  alternates: { canonical: "/cra" },
};
export default function Page() {
  return (
    <>
      <Header />
      <main id="main" className="container legal-page">
        <span className="eyebrow">
          REGULATION (EU) 2024/2847 · REVIEWED 28 SEP 2026
        </span>
        <h1>Cyber Resilience Act for Software Manufacturers</h1>
        <p>
          The CRA establishes cybersecurity requirements for products with
          digital elements made available on the EU market. Product scope,
          exclusions and classification determine which obligations apply.
        </p>
        <OfficialLink href={sources.law}>
          Read the regulation · Articles 2–3
        </OfficialLink>
        <div className="milestones">
          {milestones.map((m) => (
            <article key={m.date}>
              <span className="mono">{m.date}</span>
              <h3>{m.title}</h3>
              <p>{m.text}</p>
            </article>
          ))}
        </div>
        <OfficialLink href={sources.commission}>
          Official application timeline
        </OfficialLink>
        <h2>Product scope, including remote processing</h2>
        <p>
          Software and hardware can fall within the scope. A remote data
          processing solution can be part of the product when it is designed by
          or under the manufacturer’s responsibility and its absence would
          prevent a product function. This does not place every SaaS service
          automatically in scope.
        </p>
        <OfficialLink href={sources.law}>
          Article 3(1)–(2), recitals 11–12
        </OfficialLink>
        <h2>Technical evidence and product security</h2>
        <p>
          Article 13 and Annex I address manufacturer responsibilities,
          cybersecurity properties and vulnerability handling. Annex I, Part II
          includes component identification and documentation using an SBOM.
          Annex II concerns user information. Annexes III and IV identify
          important and critical product categories; Annex VII sets out
          technical documentation content.
        </p>
        <p>
          A release record can help organize some supporting engineering
          evidence. A Release Passport does not replace the full technical
          documentation, conformity assessment or other obligations.
        </p>
        <OfficialLink href={sources.law}>
          Article 13 · Annexes I–IV and VII
        </OfficialLink>
        <h2>Article 14 reporting</h2>
        <p>
          Manufacturers must report actively exploited vulnerabilities and
          severe incidents affecting product security. The reporting obligations
          apply from 11 September 2026.
        </p>
        <ul>
          <li>
            Early warning: without undue delay and within 24 hours of awareness.
          </li>
          <li>
            Notification: without undue delay and within 72 hours of awareness,
            subject to the information already provided.
          </li>
          <li>
            Actively exploited vulnerability: final report no later than 14 days
            after a corrective or mitigating measure is available.
          </li>
          <li>
            Severe incident: final report within one month after the incident
            notification. Ongoing incidents require a progress report then a
            final report within one month of handling.
          </li>
        </ul>
        <p>
          These are maximum time limits under the specified reporting
          conditions, not a reason to delay. The regulation defines the report
          contents and conditions.
        </p>
        <OfficialLink href={sources.reporting}>
          Commission reporting guidance
        </OfficialLink>
        <OfficialLink href={sources.law}>
          Article 14(2), (4) and (5)
        </OfficialLink>
        <h2>The Single Reporting Platform</h2>
        <p>
          ENISA’s SRP is the official reporting platform, operational from 11
          September 2026. Relaseal does not submit reports and has no SRP
          integration.
        </p>
        <OfficialLink href={sources.enisa}>
          ENISA platform guidance
        </OfficialLink>
        <OfficialLink href={sources.portal}>
          Open the official portal
        </OfficialLink>
        <h2>Start with your release workflow</h2>
        <p>
          Identify which evidence you already produce and which version it
          describes. The founding pilot explores that workflow with software
          manufacturers.
        </p>
        <CTA />
        <p className="tiny" style={{ marginTop: 30 }}>
          This information is technical guidance and does not constitute legal
          advice. Exact obligations depend on product scope and classification.
        </p>
      </main>
      <Footer />
    </>
  );
}
