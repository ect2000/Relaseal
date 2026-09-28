import { Header, Footer, CTA } from "@/components/ui";
export default function NotFound() {
  return (
    <>
      <Header />
      <main id="main" className="container thank-you not-found">
        <span className="eyebrow">404 / NOT FOUND</span>
        <h1>This record isn’t here.</h1>
        <p>Return to Relaseal or explore the demo workspace.</p>
        <CTA href="/">Back to Relaseal</CTA>
      </main>
      <Footer />
    </>
  );
}
