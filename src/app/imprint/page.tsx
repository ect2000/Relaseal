import { Header, Footer } from "@/components/ui";
export const dynamic = "force-dynamic";
export const metadata = {
  title: "Imprint",
  alternates: { canonical: "/imprint" },
};
export default function Page() {
  return (
    <>
      <Header />
      <main id="main" className="container legal-page">
        <span className="eyebrow">ABOUT THIS WEBSITE</span>
        <h1>Imprint</h1>
        <p>
          Relaseal is a product in the pilot and validation stage. This website
          presents an interactive product concept and a founding pilot
          programme.
        </p>
        {process.env.LEGAL_OPERATOR_NAME && (
          <>
            <h2>Operator</h2>
            <p>{process.env.LEGAL_OPERATOR_NAME}</p>
          </>
        )}
        {process.env.LEGAL_PUBLIC_ADDRESS && (
          <p>{process.env.LEGAL_PUBLIC_ADDRESS}</p>
        )}
        {process.env.LEGAL_CONTACT_EMAIL && (
          <p>
            <a href={`mailto:${process.env.LEGAL_CONTACT_EMAIL}`}>
              {process.env.LEGAL_CONTACT_EMAIL}
            </a>
          </p>
        )}
        <h2>Publication status</h2>
        <p>
          {process.env.LEGAL_OPERATOR_NAME
            ? "Only confirmed operator details are shown above."
            : "Operator details are pending publication. No company registration, registered office or legal status is asserted by this website."}
        </p>
        <h2>Independent product</h2>
        <p>
          Relaseal is not affiliated with or endorsed by the European Union,
          European Commission or ENISA. Release Passport is a Relaseal product
          concept, not an official certification or regulatory designation.
        </p>
        <p>
          This information is technical guidance and does not constitute legal
          advice.
        </p>
      </main>
      <Footer />
    </>
  );
}
