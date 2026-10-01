import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { technicalFile, type Section } from "@/server/services/techfile";
import { listMembers } from "@/server/services/orgs";
import { CRA } from "@/server/compliance/cra";
import { productOr404 } from "../../../../../../_lib/product";
import { PrintButton } from "@/components/app/print-button";

export const metadata = { title: "Technical file (print)" };

export default async function PrintTechnicalFile({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const tf = await withOrg(ctx.org.id, (tx) => technicalFile(tx, product.id));
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  if (!tf.current) return <p className="rs-sub">No technical file version saved yet.</p>;
  const sections = tf.current.sections as Section[];
  const a = tf.approvals[0];
  return (
    <article className="rs-report rs-stack">
      <div className="rs-row rs-noprint" style={{ justifyContent: "flex-end" }}><PrintButton /></div>
      <header>
        <p className="rs-eyebrow">{ctx.org.name} · {CRA.version}</p>
        <h1 className="rs-h1">{tf.doc?.title}</h1>
        <p className="rs-sub">
          Version {tf.current.version}, saved {tf.current.createdAt.toISOString().slice(0, 10)} by {members.get(tf.current.actorUserId) ?? "former member"}.{" "}
          {tf.approved && a ? `Approved by ${members.get(a.actorUserId) ?? "former member"} on ${a.createdAt.toISOString().slice(0, 10)}.` : "Not approved."}
        </p>
        <p className="rs-small rs-muted rs-break">Version digest {tf.current.digest}</p>
      </header>
      {sections.map((s) => (
        <section key={s.key} className="rs-card pad">
          <h2 className="rs-h2">{s.reference} — {s.title}</h2>
          {s.generated.map((p, i) => (
            <p key={i} className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap" }}>
              {p.text} <span className="rs-muted">[{p.citations.map((c) => c.label).join("; ")}]</span>
            </p>
          ))}
          {s.human && <p className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap" }}>{s.human}</p>}
          {s.gaps.length > 0 && <p className="rs-small rs-muted">Open items: {s.gaps.join(" ")}</p>}
        </section>
      ))}
      <p className="rs-small rs-muted">
        Prepared with Relaseal from the manufacturer&apos;s evidence. This document supports the manufacturer&apos;s own conformity work; Relaseal is not a notified
        body and does not certify conformity.
      </p>
    </article>
  );
}
