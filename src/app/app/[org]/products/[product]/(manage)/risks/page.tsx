import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { riskRegister, TREATMENTS, DEFAULT_METHOD, type RiskContent } from "@/server/services/risks";
import { IssueControl } from "@/components/app/issue-control";
import { getTracker, issueLinksFor } from "@/server/services/trackers";
import { approvalsFor } from "@/server/services/approvals";
import { listMembers } from "@/server/services/orgs";
import { CRA_REQUIREMENTS } from "@/server/compliance/cra";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { ApprovalPanel } from "@/components/app/approval-panel";
import { productOr404 } from "../../../../../_lib/product";
import { riskAction, riskStatusAction, decideAction } from "../../../../compliance-actions";

export const metadata = { title: "Risks" };

const PART_I = CRA_REQUIREMENTS.filter((r) => r.id.startsWith("CRA-AI-P1-"));
const STATUS_TONE = { draft: "", in_review: "warn", approved: "ok", retired: "" } as const;

function Scale({ name, label, value }: { name: string; label: string; value?: number }) {
  return (
    <label className="rs-field">
      <span>{label}</span>
      <select className="rs-select" name={name} defaultValue={String(value ?? 3)}>
        {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
      </select>
    </label>
  );
}

function RiskForm({ c }: { c?: RiskContent }) {
  return (
    <>
      <label className="rs-field"><span>Risk</span><input className="rs-input" name="title" required minLength={3} defaultValue={c?.title} placeholder="Update channel tampering" /></label>
      <div className="rs-grid cols-2">
        <label className="rs-field"><span>Asset</span><input className="rs-input" name="asset" required defaultValue={c?.asset} /></label>
        <label className="rs-field"><span>Threat</span><input className="rs-input" name="threat" required defaultValue={c?.threat} /></label>
      </div>
      <label className="rs-field"><span>Scenario</span><textarea className="rs-textarea" name="scenario" defaultValue={c?.scenario} style={{ minHeight: 60 }} /></label>
      <div className="rs-grid cols-2"><Scale name="impact" label="Impact (1–5)" value={c?.impact} /><Scale name="likelihood" label="Likelihood (1–5)" value={c?.likelihood} /></div>
      <label className="rs-field"><span>Existing controls</span><textarea className="rs-textarea" name="existingControls" defaultValue={c?.existingControls} style={{ minHeight: 50 }} /></label>
      <label className="rs-field"><span>Mitigation</span><textarea className="rs-textarea" name="mitigation" defaultValue={c?.mitigation} style={{ minHeight: 50 }} /></label>
      <div className="rs-grid cols-2">
        <label className="rs-field"><span>Treatment</span>
          <select className="rs-select" name="treatment" defaultValue={c?.treatment ?? "mitigate"}>{TREATMENTS.map((t) => <option key={t} value={t}>{t}</option>)}</select>
        </label>
        <label className="rs-field"><span>Owner</span><input className="rs-input" name="owner" defaultValue={c?.owner} /></label>
      </div>
      <div className="rs-grid cols-2"><Scale name="residualImpact" label="Residual impact" value={c?.residualImpact} /><Scale name="residualLikelihood" label="Residual likelihood" value={c?.residualLikelihood} /></div>
      <details>
        <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>Related Annex I Part I requirements</summary>
        <div className="rs-stack" style={{ gap: 2, marginTop: 6 }}>
          {PART_I.map((r) => (
            <label key={r.id} className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="requirements" value={r.id} defaultChecked={c?.requirements.includes(r.id)} /> {r.reference} {r.title}</label>
          ))}
        </div>
      </details>
      <label className="rs-field"><span>Methodology</span><input className="rs-input" name="methodology" defaultValue={c?.methodology ?? DEFAULT_METHOD} /></label>
    </>
  );
}

export default async function Risks({ params, searchParams }: { params: Promise<{ org: string; product: string }>; searchParams: Promise<{ risk?: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const { risk: riskId } = await searchParams;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const register = await withOrg(ctx.org.id, (tx) => riskRegister(tx, product.id));
  const { tracker, links } = await withOrg(ctx.org.id, async (tx) => ({ tracker: await getTracker(tx), links: await issueLinksFor(tx, "risk", register.map((r) => r.id)) }));
  const selected = register.find((r) => r.id === riskId);
  const approvals = selected ? await withOrg(ctx.org.id, (tx) => approvalsFor(tx, "risk_revision", selected.current.id)) : [];
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const manage = can(ctx.role, "framework.manage");
  const base = `/app/${slug}/products/${product.slug}/risks`;
  return (
    <div className="rs-grid side">
      <section className="rs-card" aria-labelledby="reg">
        <header>
          <h2 id="reg">Cybersecurity risk register</h2>
          <span className="rs-small rs-muted">{register.filter((r) => r.status === "approved").length} of {register.filter((r) => r.status !== "retired").length} approved</span>
        </header>
        {register.length === 0 ? (
          <div className="rs-empty"><strong>No risks yet</strong>Record assets, threats, mitigations and residual risk. Art 13(2)–(4) requires a documented risk assessment.</div>
        ) : (
          <table className="rs-table stack">
            <thead><tr><th>Risk</th><th className="num">Inherent</th><th>Treatment</th><th className="num">Residual</th><th>Status</th></tr></thead>
            <tbody>
              {register.map((r) => (
                <tr key={r.id} style={r.id === riskId ? { background: "#141a24" } : undefined}>
                  <td data-label="Risk"><Link className="rs-link" href={`${base}?risk=${r.id}#detail`}>{r.key} {r.content.title}</Link><div className="rs-small rs-muted">{r.content.asset} · {r.content.threat}</div><IssueControl slug={slug} entityType="risk" entityId={r.id} provider={tracker?.provider ?? null} link={links.get(r.id)} canCreate={can(ctx.role, "vuln.triage")} /></td>
                  <td data-label="Inherent" className="num">{r.inherent}</td>
                  <td data-label="Treatment">{r.content.treatment}</td>
                  <td data-label="Residual" className="num">{r.residual}</td>
                  <td data-label="Status"><span className={`rs-chip ${STATUS_TONE[r.status]}`}>{r.status.replace("_", " ")}</span> <span className="rs-small rs-muted">rev {r.currentRevision}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="rs-small rs-muted" style={{ padding: "8px 16px 14px", margin: 0 }}>
          Scores are impact × likelihood under your organization&apos;s methodology. Relaseal does not prescribe a scoring method.
        </p>
      </section>

      <aside id="detail" className={`rs-stack ${selected ? "rs-detail-first" : ""}`}>
        {selected ? (
          <section className="rs-card">
            <header><h2>{selected.key} · revision {selected.currentRevision}</h2><Link className="rs-link rs-small" href={base} scroll={false}>Close</Link></header>
            <div className="rs-body rs-stack">
              <ApprovalPanel
                digest={selected.current.digest}
                approvals={approvals}
                members={members}
                canApprove={can(ctx.role, "framework.approve")}
                action={decideAction.bind(null, slug, "risk_revision", selected.current.id)}
              />
              {manage && selected.status !== "in_review" && selected.status !== "approved" && (
                <ActionForm action={riskStatusAction.bind(null, slug, selected.id)} className="rs-row">
                  <input type="hidden" name="status" value="in_review" />
                  <SubmitButton className="rs-btn sm" pendingLabel="…">Submit for review</SubmitButton>
                </ActionForm>
              )}
              {manage && (
                <details>
                  <summary className="rs-small" style={{ cursor: "pointer" }}>Edit (creates revision {selected.currentRevision + 1})</summary>
                  <ActionForm action={riskAction.bind(null, slug, product.id, selected.id)}>
                    <RiskForm c={selected.content} />
                    <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Saving…">Save revision</SubmitButton></div>
                  </ActionForm>
                </details>
              )}
              <details>
                <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>Revision history ({selected.history.length})</summary>
                <ol className="rs-timeline" style={{ marginTop: 8 }}>
                  {selected.history.map((h) => <li key={h.id}>Revision {h.revision} · {members.get(h.actorUserId) ?? "former member"} · <When date={h.createdAt} time /></li>)}
                </ol>
              </details>
              {manage && selected.status !== "retired" && (
                <ActionForm action={riskStatusAction.bind(null, slug, selected.id)} className="rs-row">
                  <input type="hidden" name="status" value="retired" />
                  <SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">Retire risk</SubmitButton>
                </ActionForm>
              )}
            </div>
          </section>
        ) : manage ? (
          <section className="rs-card">
            <header><h2>Add risk</h2></header>
            <div className="rs-body">
              <ActionForm action={riskAction.bind(null, slug, product.id, null)} resetOnSuccess>
                <RiskForm />
                <div className="rs-row"><SubmitButton pendingLabel="Adding…">Add risk</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        ) : null}
      </aside>
    </div>
  );
}
