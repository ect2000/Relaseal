import { Header, Footer, CTA } from "@/components/ui";
import { Check } from "lucide-react";
export const metadata = {
  title: "Pilot request received",
  robots: { index: false, follow: true },
};
export default function Page() {
  return (
    <>
      <Header />
      <main id="main" className="container thank-you">
        <span className="success-icon">
          <Check size={30} />
        </span>
        <span className="eyebrow">REQUEST RECEIVED</span>
        <h1>You’re on the Relaseal pilot list.</h1>
        <p>
          We’ll review your product and reach out if it’s a good fit for the
          founding pilot.
        </p>
        <CTA href="/demo">Explore the demo</CTA>
      </main>
      <Footer />
    </>
  );
}
