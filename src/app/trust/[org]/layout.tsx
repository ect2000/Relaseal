import Link from "next/link";
import { notFound } from "next/navigation";
import { productConfigured } from "@/server/env";
import { publicOrganization } from "@/server/services/disclosure";
import "../../app/product.css";

export const metadata = { robots: { index: true, follow: true } };

/** Public trust pages of an organization that published a disclosure policy. */
export default async function TrustLayout({ children, params }: { children: React.ReactNode; params: Promise<{ org: string }> }) {
  if (!productConfigured()) notFound();
  const { org: slug } = await params;
  const org = await publicOrganization(slug);
  if (!org) notFound();
  return (
    <div style={{ maxWidth: 880, margin: "0 auto", padding: "24px 16px 64px", minHeight: "100vh" }}>
      <header className="rs-row" style={{ justifyContent: "space-between", marginBottom: 24 }}>
        <strong style={{ fontSize: 18 }}>{org.name}</strong>
        <nav className="rs-row rs-small" aria-label="Trust">
          <Link className="rs-link" href={`/trust/${slug}/security`}>Seguridad / Security</Link>
          <Link className="rs-link" href={`/trust/${slug}/advisories`}>Avisos / Advisories</Link>
        </nav>
      </header>
      <main id="main" className="rs-stack">{children}</main>
      <footer className="rs-small rs-muted" style={{ marginTop: 48 }}>
        Powered by <Link className="rs-link" href="/">Relaseal</Link>
      </footer>
    </div>
  );
}
