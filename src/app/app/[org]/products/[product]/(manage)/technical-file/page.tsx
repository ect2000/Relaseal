import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { generateSections, technicalFile, type Section } from "@/server/services/techfile";
import { listMembers } from "@/server/services/orgs";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { ApprovalPanel } from "@/components/app/approval-panel";
import { productOr404 } from "../../../../../_lib/product";
import { technicalFileAction, decideAction } from "../../../../compliance-actions";
import { Citations } from "./citations";

export const metadata = { title: "Technical file" };

export default async function TechnicalFile({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const { tf, preview } = await withOrg(ctx.org.id, async (tx) => ({ tf: await technicalFile(tx, product.id), preview: await generateSections(tx, product.id) }));
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const current = (tf.current?.sections ?? null) as Section[] | null;
  const humanOf = (k: string) => current?.find((s) => s.key === k)?.human ?? "";
  const manage = can(ctx.role, "framework.manage");
  const base = `/app/${slug}/products/${product.slug}`;
  const gaps = preview.flatMap((s) => s.gaps.map((g) => ({ section: s.reference, g })));
  return (
    <div className="rs-grid side">
      <div className="rs-stack">
        <p className="rs-sub" style={{ margin: 0 }}>
          Structure follows Annex VII. Generated paragraphs come from Relaseal data and cite their source; your text is stored alongside. Nothing here is
          AI-generated. Each saved version is immutable and needs approval.
        </p>
        <ActionForm action={technicalFileAction.bind(null, slug, product.id, preview.map((s) => s.key))}>
          {preview.map((s) => (
            <section key={s.key} className="rs-card" aria-labelledby={`tf-${s.key}`}>
              <header><h2 id={`tf-${s.key}`}>{s.title}</h2><span className="rs-mono rs-small rs-muted">{s.reference}</span></header>
              <div className="rs-body rs-stack" style={{ gap: 10 }}>
                {s.generated.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>No data available yet.</p>}
                {s.generated.map((p, i) => (
                  <div key={i} className="rs-small">
                    <span style={{ whiteSpace: "pre-wrap" }}>{p.text}</span>
                    <Citations items={p.citations} base={base} />
                  </div>
                ))}
                {s.gaps.length > 0 && (
                  <ul className="rs-small st-attention" style={{ margin: 0, paddingLeft: 18 }}>
                    {s.gaps.map((g, i) => <li key={i}>{g}</li>)}
                  </ul>
                )}
                <label className="rs-field">
                  <span>Your text for this section</span>
                  <textarea className="rs-textarea" name={`human_${s.key}`} defaultValue={humanOf(s.key)} disabled={!manage} style={{ minHeight: 70 }} />
                </label>
              </div>
            </section>
          ))}
          {manage && (
            <div className="rs-card pad rs-row">
              <input className="rs-input" name="changeNote" placeholder="Change note (optional)" aria-label="Change note" style={{ flex: 1 }} />
              <SubmitButton pendingLabel="Saving…">Save as version {(tf.doc?.currentVersion ?? 0) + 1}</SubmitButton>
            </div>
          )}
        </ActionForm>
      </div>

      <aside className="rs-stack">
        <section className="rs-card">
          <header><h2>Current version</h2>{tf.current ? <span className="rs-chip">v{tf.current.version}</span> : <span className="rs-chip warn">None</span>}</header>
          <div className="rs-body rs-stack">
            {tf.current ? (
              <>
                <span className="rs-small rs-muted">Saved <When date={tf.current.createdAt} time /> by {members.get(tf.current.actorUserId) ?? "former member"}{tf.current.changeNote ? ` · ${tf.current.changeNote}` : ""}</span>
                <Link className="rs-btn sm" href={`${base}/technical-file/print`}>Printable version</Link>
                <ApprovalPanel
                  digest={tf.current.digest}
                  approvals={tf.approvals}
                  members={members}
                  canApprove={can(ctx.role, "framework.approve")}
                  action={decideAction.bind(null, slug, "technical_document_version", tf.current.id)}
                />
              </>
            ) : (
              <p className="rs-small rs-muted" style={{ margin: 0 }}>Save a first version to start the technical file.</p>
            )}
          </div>
        </section>
        <section className="rs-card">
          <header><h2>Open gaps ({gaps.length})</h2></header>
          <ul className="rs-small" style={{ margin: 0, padding: "12px 16px 14px 32px" }}>
            {gaps.map((x, i) => <li key={i}><span className="rs-mono rs-muted">{x.section}</span> {x.g}</li>)}
          </ul>
        </section>
        {tf.versions.length > 1 && (
          <section className="rs-card">
            <header><h2>Versions</h2></header>
            <ol className="rs-timeline" style={{ padding: 16 }}>
              {tf.versions.map((v) => <li key={v.id}>v{v.version} · <When date={v.createdAt} time /> · {members.get(v.actorUserId) ?? "former member"}</li>)}
            </ol>
          </section>
        )}
      </aside>
    </div>
  );
}
