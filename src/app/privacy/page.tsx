import { Header, Footer } from "@/components/ui";
export const dynamic = "force-dynamic";
export const metadata = {
  title: "Privacy",
  alternates: { canonical: "/privacy" },
};
export default function Page() {
  const contact = process.env.LEGAL_CONTACT_EMAIL;
  return (
    <>
      <Header />
      <main id="main" className="container legal-page">
        <span className="eyebrow">
          PILOT / VALIDATION STAGE · 28 SEPTEMBER 2026
        </span>
        <h1>Privacy notice</h1>
        <p>
          Relaseal is in an early pilot and validation phase. This notice
          describes the data handled by this website. No registered legal entity
          is implied.
        </p>
        <h2>Who operates this website</h2>
        <p>
          {process.env.LEGAL_OPERATOR_NAME ||
            "The operator’s publishable identity has not yet been configured. Production pilot registration should remain disabled until the operator and contact details are published."}
        </p>
        {contact && (
          <p>
            Privacy contact: <a href={`mailto:${contact}`}>{contact}</a>
          </p>
        )}
        <h2>Pilot requests</h2>
        <p>
          When registration is connected, we collect your name, work email,
          company, product URL, product type and optional message to assess your
          request and discuss a potential pilot. We also record your
          acknowledgement of this notice. Please do not submit credentials,
          private source code or sensitive incident details.
        </p>
        <p>
          We use these details to take steps at your request toward a potential
          pilot agreement. We do not subscribe you to marketing emails. We
          retain unsuccessful pilot requests for up to 12 months, then delete
          them unless a continuing business relationship or legal obligation
          requires otherwise. The operator must perform this deletion; it is not
          automated in this first version.
        </p>
        <h2>Attribution and analytics</h2>
        <p>
          The site uses Vercel Web Analytics for aggregate traffic and
          interaction measurement. Events describe actions such as opening the
          demo or requesting pilot access; form contents and email addresses are
          not included. Hosting providers may process technical request
          metadata.
        </p>
        <p>
          Campaign parameters (utm_source, utm_medium, utm_campaign and
          utm_content) and the referring site’s origin may be kept in session
          storage and attached to a submitted request to understand its source.
          This storage ends when the browser session ends. Referrer paths and
          query strings are not collected.
        </p>
        <p>
          An optional PostHog adapter is inactive by default. It requires
          explicit analytics consent before sending events; no consent interface
          is enabled in this version.
        </p>
        <h2>Storage and service providers</h2>
        <p>
          Vercel hosts the website. When configured, Supabase stores pilot
          requests in the operator’s selected project region. The server holds
          the storage credentials; public visitors cannot browse requests.
          Providers’ processing terms, locations and any international-transfer
          safeguards must be reviewed by the operator before enabling live
          collection.
        </p>
        <h2>Abuse prevention</h2>
        <p>
          We use an IP-derived daily hash for submission limits. Rate-limit
          entries expire after one hour and are cleaned up on subsequent
          submissions. The application does not store raw IP addresses in the
          leads table. Hosting infrastructure may maintain its own security
          logs.
        </p>
        <h2>Your choices and rights</h2>
        <p>
          You may request access, correction, deletion or restriction of your
          personal data and exercise applicable objection or portability rights.
          You may also complain to your relevant data protection authority. Use
          the privacy contact above once published. If no contact is shown, do
          not submit personal data.
        </p>
        <h2>Demo data</h2>
        <p>
          The Northstar workspace is fictional. Exploring it does not connect
          your repositories or submit reports. Local development submissions are
          test data stored on the developer’s computer.
        </p>
      </main>
      <Footer />
    </>
  );
}
