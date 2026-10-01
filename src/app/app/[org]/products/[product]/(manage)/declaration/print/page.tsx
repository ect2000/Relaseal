import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { declarationView } from "@/server/services/declarations";
import { renderDeclaration, type DocLang } from "@/server/compliance/declaration";
import { PrintButton } from "@/components/app/print-button";
import { productOr404 } from "../../../../../../_lib/product";

export const metadata = { title: "EU declaration of conformity (print)" };

export default async function PrintDeclaration({ params, searchParams }: { params: Promise<{ org: string; product: string }>; searchParams: Promise<{ lang?: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const lang: DocLang = (await searchParams).lang === "en" ? "en" : "es";
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const v = await withOrg(ctx.org.id, (tx) => declarationView(tx, product.id));
  if (!v.current) return <p className="rs-sub">No declaration revision saved yet.</p>;
  const d = renderDeclaration(lang, v.current.content as Record<string, string>);
  const es = lang === "es";
  return (
    <article className="rs-report rs-stack" lang={lang}>
      <div className="rs-row rs-noprint" style={{ justifyContent: "space-between" }}>
        <span className="rs-small rs-muted">
          {v.approved ? (es ? "Revisión aprobada" : "Approved revision") : es ? "BORRADOR — revisión no aprobada" : "DRAFT — revision not approved"} · {v.current.digest}
        </span>
        <PrintButton />
      </div>
      <header>
        <h1 className="rs-h1">{d.title}</h1>
        <p className="rs-sub">{es ? "Reglamento (UE) 2024/2847, anexo V" : "Regulation (EU) 2024/2847, Annex V"} · {es ? "Revisión" : "Revision"} {v.current.revision}</p>
      </header>
      {d.lines.map((l) => (
        <section key={l.n} className="rs-card pad">
          <h2 className="rs-h2">{l.n}. {l.heading}</h2>
          <p className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap", margin: 0 }}>{l.text}</p>
        </section>
      ))}
      <section className="rs-card pad">
        <p className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap", margin: 0 }}>{d.signature}</p>
        <p className="rs-small rs-muted" style={{ marginTop: 28 }}>{es ? "Firma:" : "Signature:"} ______________________________</p>
      </section>
      <section className="rs-card pad">
        <h2 className="rs-h2">{es ? "Declaración UE de conformidad simplificada (anexo VI)" : "Simplified EU declaration of conformity (Annex VI)"}</h2>
        <p className="rs-small" style={{ color: "inherit", margin: 0 }}>{d.simplified}</p>
      </section>
    </article>
  );
}
