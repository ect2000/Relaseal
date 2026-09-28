import { Header, Footer } from "@/components/ui";
import { PilotForm } from "@/components/pilot-form";
import { leadRepository } from "@/lib/leads";
export const dynamic = "force-dynamic";
export const metadata = {
  title: "Join the founding pilot",
  alternates: { canonical: "/pilot" },
};
export default async function Page({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const p = await searchParams;
  const scanner = p.source === "scanner";
  let available = false;
  try {
    available = !!leadRepository();
  } catch {}
  return (
    <>
      <Header />
      <main id="main" className="container pilot-page">
        <div>
          <span className="eyebrow">
            {scanner
              ? "PRODUCT SCANNER — PRIVATE PILOT"
              : "FOUNDING CUSTOMER PROGRAMME"}
          </span>
          <h1>
            {scanner ? (
              <>
                Let’s understand
                <br />
                your product.
              </>
            ) : (
              <>
                Your next release.
                <br />
                <span className="muted">With the evidence.</span>
              </>
            )}
          </h1>
          <p>
            {scanner
              ? "CRA product scanner is currently available to pilot companies. Request early access; this page does not perform automated analysis."
              : "Help shape Relaseal around a real engineering workflow. We’re looking for software manufacturers shipping products in Europe."}
          </p>
          <div className="pilot-benefits">
            {[
              "Map your product and release workflow",
              "Establish an initial evidence baseline",
              "Review a sample Release Passport",
              "Discuss a focused paid pilot",
            ].map((s, i) => (
              <p key={s}>
                <span className="mono">0{i + 1}</span>
                {s}
              </p>
            ))}
          </div>
          <span className="tiny">
            Private pilot pricing. Scope agreed together.
          </span>
        </div>
        <div>
          <PilotForm
            source={scanner ? "scanner" : "pilot"}
            initialUrl={
              typeof p.product_url === "string"
                ? p.product_url.slice(0, 2048)
                : ""
            }
            available={available}
            development={available && !process.env.NEXT_PUBLIC_SUPABASE_URL}
          />
        </div>
      </main>
      <Footer />
    </>
  );
}
