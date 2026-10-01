import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { linkableEvidence, mappingHistory, requirementView } from "@/server/services/compliance";
import { listMembers } from "@/server/services/orgs";
import { DOCUMENT_KINDS } from "@/server/services/governance";
import { MAPPING_STATUSES, MAPPING_STATUS_LABEL, type MappingStatus } from "@/server/compliance/types";
import { CRA } from "@/server/compliance/cra";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { EVIDENCE_TYPE_LABEL } from "@/components/app/labels";
import { productOr404 } from "../../../../../_lib/product";
import { linkEvidenceAction, mappingAction, productDocumentAction, unlinkEvidenceAction } from "../../../../compliance-actions";

export const metadata = { title: "Compliance map" };

const TONE: Record<MappingStatus, string> = {
  NOT_ASSESSED: "",
  IN_PROGRESS: "info",
  EVIDENCE_AVAILABLE: "ok",
  REVIEW_REQUIRED: "warn",
  NOT_APPLICABLE_WITH_REASON: "",
};
const CTL_TONE = { satisfied: "ok", partial: "warn", missing: "bad", manual: "" } as const;

export default async function Compliance({
  params,
  searchParams,
}: {
  params: Promise<{ org: string; product: string }>;
  searchParams: Promise<{ req?: string; status?: string; category?: string }>;
}) {
  const { org: slug, product: productSlug } = await params;
  const sp = await searchParams;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const view = await withOrg(ctx.org.id, (tx) => requirementView(tx, product.id));
  const selected = sp.req ? view.rows.find((r) => r.id === sp.req) : undefined;
  const [candidates, history] = selected
    ? await withOrg(ctx.org.id, async (tx) => [await linkableEvidence(tx, product.id), await mappingHistory(tx, product.id, selected.id)] as const)
    : [[], []];
  const members = await listMembers(ctx.org.id);
  const names = new Map(members.map((m) => [m.userId, m.name]));
  const manage = can(ctx.role, "framework.manage");
  const base = `/app/${slug}/products/${product.slug}/compliance`;
  const statusOf = (r: (typeof view.rows)[number]): MappingStatus => r.mapping?.status ?? "NOT_ASSESSED";
  const categories = [...new Set(view.rows.map((r) => r.category))];
  const rows = view.rows.filter((r) => (!sp.status || statusOf(r) === sp.status) && (!sp.category || r.category === sp.category));
  const qs = (o: Record<string, string | undefined>) => {
    const p = new URLSearchParams(Object.entries({ status: sp.status, category: sp.category, ...o }).filter(([, v]) => v) as [string, string][]);
    return p.size ? `${base}?${p}` : base;
  };

  return (
    <div className="rs-stack">
      <div className="rs-row" style={{ justifyContent: "space-between" }}>
        <p className="rs-sub" style={{ margin: 0, maxWidth: 760 }}>
          {CRA.name} ({CRA.version}). Requirement → controls → evidence. Statuses describe your workflow; they are not a legal compliance determination.{" "}
          <a className="rs-link" href={CRA.officialUrl} target="_blank" rel="noreferrer noopener">Official text</a>
        </p>
        <div className="rs-row" style={{ gap: 6 }}>
          {MAPPING_STATUSES.map((s) => (
            <Link key={s} href={qs({ status: sp.status === s ? undefined : s, req: undefined })} className={`rs-chip ${TONE[s]}`} aria-current={sp.status === s ? "true" : undefined}>
              {MAPPING_STATUS_LABEL[s]} {view.summary[s]}
            </Link>
          ))}
        </div>
      </div>
      <nav className="rs-row" aria-label="Requirement categories" style={{ gap: 6 }}>
        <Link className={`rs-chip ${!sp.category ? "info" : ""}`} href={qs({ category: undefined, req: undefined })}>All</Link>
        {categories.map((c) => (
          <Link key={c} className={`rs-chip ${sp.category === c ? "info" : ""}`} href={qs({ category: c, req: undefined })}>{c}</Link>
        ))}
      </nav>

      <div className="rs-grid side">
        <section className="rs-card" aria-label="Requirements">
          <div className="rs-table-wrap">
            <table className="rs-table stack">
              <thead><tr><th>Requirement</th><th>Controls</th><th>Status</th></tr></thead>
              <tbody>
                {rows.map((r) => {
                  const st = statusOf(r);
                  return (
                    <tr key={r.id} style={selected?.id === r.id ? { background: "#141a24" } : undefined}>
                      <td data-label="Requirement">
                        <Link className="rs-link" href={`${qs({ req: r.id })}#detail`}>{r.title}</Link>
                        <div className="rs-mono rs-muted" style={{ fontSize: 10.5 }}>{r.reference}{r.appliesFrom && r.appliesFrom !== "2027-12-11" ? ` · applies from ${r.appliesFrom}` : ""}</div>
                      </td>
                      <td data-label="Controls">
                        <span className="rs-row" style={{ gap: 4 }}>
                          {r.controls.map((c) => <span key={c.controlId} className={`rs-chip ${CTL_TONE[c.state]}`} title={`${c.title}: ${c.detail}`}>{c.state === "manual" ? "manual" : c.state}</span>)}
                          {r.linked.length > 0 && <span className="rs-chip info">{r.linked.length} linked</span>}
                        </span>
                      </td>
                      <td data-label="Status">
                        <span className={`rs-chip ${TONE[st]}`}>{MAPPING_STATUS_LABEL[st]}</span>
                        {st !== r.suggested && r.suggested !== "NOT_ASSESSED" && st !== "NOT_APPLICABLE_WITH_REASON" && (
                          <div className="rs-small rs-muted">Evidence suggests: {MAPPING_STATUS_LABEL[r.suggested]}</div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>

        <aside id="detail" className={`rs-stack ${selected ? "rs-detail-first" : ""}`} aria-label="Requirement detail">
          {selected ? (
            <section className="rs-card">
              <header><h2>{selected.reference}</h2><Link className="rs-link rs-small" href={qs({ req: undefined })} scroll={false}>Close</Link></header>
              <div className="rs-body rs-stack">
                <div>
                  <strong style={{ fontWeight: 600 }}>{selected.title}</strong>
                  <p className="rs-small rs-muted" style={{ margin: "4px 0" }}>{selected.description}</p>
                  <a className="rs-link rs-small" href={selected.officialUrl} target="_blank" rel="noreferrer noopener">Official text</a>
                  <span className="rs-small rs-muted"> · paraphrase, applies from {selected.appliesFrom}</span>
                </div>
                <div className="rs-stack" style={{ gap: 8 }}>
                  <span className="rs-eyebrow">Controls</span>
                  {selected.controls.map((c) => (
                    <div key={c.controlId} className="rs-small">
                      <span className={`rs-chip ${CTL_TONE[c.state]}`}>{c.state}</span> <strong style={{ fontWeight: 600 }}>{c.title}</strong>
                      <div className="rs-muted">{c.detail}</div>
                      {c.evidence.slice(0, 4).map((e) => <div key={e.id} className="rs-muted">↳ {EVIDENCE_TYPE_LABEL[e.type] ?? e.type}: {e.title}{e.releaseVersion ? ` (${e.releaseVersion})` : ""}</div>)}
                    </div>
                  ))}
                </div>
                <div className="rs-stack" style={{ gap: 6 }}>
                  <span className="rs-eyebrow">Linked evidence</span>
                  {selected.linked.length === 0 && <span className="rs-small rs-muted">None linked.</span>}
                  {selected.linked.map((e) => (
                    <ActionForm key={e.id} action={unlinkEvidenceAction.bind(null, slug, product.id, selected.id, e.id)} className="rs-row">
                      <span className="rs-small" style={{ flex: 1 }}>{EVIDENCE_TYPE_LABEL[e.type] ?? e.type}: {e.title}</span>
                      {manage && <SubmitButton className="rs-btn sm ghost" pendingLabel="…">Unlink</SubmitButton>}
                    </ActionForm>
                  ))}
                  {manage && candidates.length > 0 && (
                    <ActionForm action={linkEvidenceAction.bind(null, slug, product.id, selected.id)} className="rs-row">
                      <select className="rs-select" name="evidenceId" aria-label="Evidence to link" style={{ flex: 1, minWidth: 0 }}>
                        {candidates.map((c) => (
                          <option key={c.id} value={c.id}>{EVIDENCE_TYPE_LABEL[c.type] ?? c.type} · {c.version ?? "product"} · {c.title.slice(0, 70)}</option>
                        ))}
                      </select>
                      <SubmitButton className="rs-btn sm" pendingLabel="…">Link</SubmitButton>
                    </ActionForm>
                  )}
                </div>
                {manage ? (
                  <ActionForm action={mappingAction.bind(null, slug, product.id, selected.id)}>
                    <span className="rs-eyebrow">Workflow</span>
                    <label className="rs-field"><span>Status</span>
                      <select className="rs-select" name="status" defaultValue={selected.mapping?.status ?? selected.suggested}>
                        {MAPPING_STATUSES.map((s) => <option key={s} value={s}>{MAPPING_STATUS_LABEL[s]}</option>)}
                      </select>
                    </label>
                    <label className="rs-field"><span>Owner</span>
                      <select className="rs-select" name="ownerUserId" defaultValue={selected.mapping?.ownerUserId ?? ""}>
                        <option value="">Unassigned</option>
                        {members.map((m) => <option key={m.userId} value={m.userId}>{m.name}</option>)}
                      </select>
                    </label>
                    <label className="rs-field"><span>Reason if not applicable</span><textarea className="rs-textarea" name="notApplicableReason" defaultValue={selected.mapping?.notApplicableReason ?? ""} style={{ minHeight: 60 }} /></label>
                    <label className="rs-field"><span>Notes</span><textarea className="rs-textarea" name="notes" defaultValue={selected.mapping?.notes ?? ""} style={{ minHeight: 60 }} /></label>
                    <label className="rs-field"><span>Next review</span><input className="rs-input" type="date" name="reviewDue" defaultValue={selected.mapping?.reviewDue ?? ""} /></label>
                    <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Saving…">Save</SubmitButton></div>
                  </ActionForm>
                ) : (
                  <p className="rs-small rs-muted">Your role can view this map but not change it.</p>
                )}
                {history.length > 0 && (
                  <details>
                    <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>History ({history.length})</summary>
                    <ol className="rs-timeline" style={{ marginTop: 8 }}>
                      {history.map((h) => (
                        <li key={h.id}>{MAPPING_STATUS_LABEL[(h.snapshot as { status: MappingStatus }).status]} · {names.get(h.actorUserId) ?? "former member"} · <When date={h.createdAt} time /></li>
                      ))}
                    </ol>
                  </details>
                )}
              </div>
            </section>
          ) : (
            <section className="rs-card">
              <header><h2>Product evidence</h2></header>
              <div className="rs-body">
                <p className="rs-small rs-muted" style={{ marginTop: 0 }}>
                  Documents that apply to the whole product (CVD policy, design, update mechanism, user instructions, EU DoC). Select a requirement to link
                  any evidence to it. Only file fingerprints are stored.
                </p>
                {can(ctx.role, "product.write") && (
                  <ActionForm action={productDocumentAction.bind(null, slug, product.id)} resetOnSuccess>
                    <label className="rs-field"><span>Title</span><input className="rs-input" name="title" required minLength={3} /></label>
                    <label className="rs-field"><span>Type</span>
                      <select className="rs-select" name="kind" defaultValue="design">{Object.entries(DOCUMENT_KINDS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
                    </label>
                    <label className="rs-field"><span>Link</span><input className="rs-input" name="url" type="url" placeholder="https://" /></label>
                    <label className="rs-field"><span>File (fingerprint only)</span><input className="rs-input" type="file" name="file" /></label>
                    <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Attaching…">Attach</SubmitButton></div>
                  </ActionForm>
                )}
              </div>
            </section>
          )}
        </aside>
      </div>
    </div>
  );
}
