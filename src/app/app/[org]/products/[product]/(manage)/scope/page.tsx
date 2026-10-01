import { desc, eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { scopeAssessments } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { scopeQuestionnaire, scopeDigest } from "@/server/services/inventory";
import { approvalsFor } from "@/server/services/approvals";
import { listMembers } from "@/server/services/orgs";
import type { ScopeFinding } from "@/server/compliance/scope";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { ApprovalPanel } from "@/components/app/approval-panel";
import { productOr404 } from "../../../../../_lib/product";
import { scopeAction, decideAction } from "../../../../compliance-actions";

export const metadata = { title: "Scope" };

const OUTCOME: Record<string, [string, string]> = {
  LIKELY_RELEVANT: ["Likely relevant", "warn"],
  POTENTIALLY_RELEVANT: ["Potentially relevant", "warn"],
  UNCLEAR: ["Unclear", ""],
  MANUAL_REVIEW_REQUIRED: ["Manual review required", "bad"],
  LIKELY_NOT_RELEVANT: ["Likely not relevant", "ok"],
};

export default async function Scope({ params }: { params: Promise<{ org: string; product: string }> }) {
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const q = scopeQuestionnaire();
  const { history, approvals } = await withOrg(ctx.org.id, async (tx) => {
    const history = await tx.select().from(scopeAssessments).where(eq(scopeAssessments.productId, product.id)).orderBy(desc(scopeAssessments.createdAt)).limit(20);
    return { history, approvals: history[0] ? await approvalsFor(tx, "scope_assessment", history[0].id) : [] };
  });
  const latest = history[0];
  const prev = latest?.answers as { answers: Record<string, string>; categories: string[] } | undefined;
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  return (
    <div className="rs-grid side">
      <section className="rs-card" aria-labelledby="q">
        <header><h2 id="q">CRA scope questionnaire</h2><span className="rs-small rs-muted">Rules {q.rulesVersion}</span></header>
        <div className="rs-body rs-stack">
          <p className="rs-alert info" style={{ margin: 0 }}>
            Guided analysis, not a legal determination. Every conclusion lists the provisions it relies on and what a qualified person must confirm.
          </p>
          <ActionForm action={scopeAction.bind(null, slug, product.id)}>
            {q.questions.map((qq) => (
              <fieldset key={qq.id} className="rs-card pad" style={{ background: "var(--panel2)", margin: 0 }}>
                <legend className="sr-only">{qq.text}</legend>
                <div className="rs-small" style={{ fontWeight: 600 }}>{qq.text}</div>
                {qq.help && <div className="rs-small rs-muted">{qq.help}</div>}
                <div className="rs-row" style={{ marginTop: 8 }}>
                  {(["yes", "no", "unsure"] as const).map((v) => (
                    <label key={v} className="rs-row rs-small" style={{ gap: 4 }}>
                      <input type="radio" name={`q_${qq.id}`} value={v} defaultChecked={(prev?.answers[qq.id] ?? "unsure") === v} /> {v}
                    </label>
                  ))}
                  <span className="rs-mono rs-muted" style={{ marginLeft: "auto", fontSize: 10.5 }}>{qq.reference}</span>
                </div>
              </fieldset>
            ))}
            <fieldset className="rs-card pad" style={{ background: "var(--panel2)", margin: 0 }}>
              <legend className="rs-small" style={{ fontWeight: 600 }}>Does the product&apos;s core functionality match any of these categories? (Annex III / IV)</legend>
              <div className="rs-grid cols-2" style={{ gap: 4, marginTop: 8 }}>
                {q.categories.map((c) => (
                  <label key={c.id} className="rs-row rs-small" style={{ gap: 6, alignItems: "flex-start", flexWrap: "nowrap" }}>
                    <input type="checkbox" name="categories" value={c.id} defaultChecked={prev?.categories.includes(c.id)} style={{ marginTop: 3 }} />
                    <span>{c.label} <span className="rs-muted">({c.cls === "critical" ? "critical" : `class ${c.cls}`})</span></span>
                  </label>
                ))}
              </div>
            </fieldset>
            {can(ctx.role, "framework.manage") && <div className="rs-row"><SubmitButton pendingLabel="Evaluating…">Record assessment</SubmitButton></div>}
          </ActionForm>
        </div>
      </section>

      <div className="rs-stack">
        <section className="rs-card" aria-labelledby="res">
          <header>
            <h2 id="res">Latest result</h2>
            {latest && <span className={`rs-chip ${OUTCOME[latest.outcome][1]}`}>{OUTCOME[latest.outcome][0]}</span>}
          </header>
          {!latest ? (
            <div className="rs-empty">No assessment recorded yet.</div>
          ) : (
            <div className="rs-body rs-stack">
              <span className="rs-small rs-muted">Recorded <When date={latest.createdAt} time /> · rules {latest.rulesVersion}</span>
              {(latest.findings as ScopeFinding[]).map((f, i) => (
                <div key={i} className="rs-stack" style={{ gap: 4 }}>
                  <strong className="rs-small" style={{ fontWeight: 600 }}>{f.topic}: {f.conclusion}</strong>
                  <span className="rs-small rs-muted">{f.reasoning}</span>
                  <span className="rs-small">
                    {f.references.map((r, j) => (
                      <span key={j}>{j > 0 && " · "}<a className="rs-link" href={r.url} target="_blank" rel="noreferrer noopener">{r.label}</a></span>
                    ))}
                    {f.confirm && <span className="rs-chip warn" style={{ marginLeft: 6 }}>confirm</span>}
                  </span>
                </div>
              ))}
              <ApprovalPanel
                title="Reviewed by"
                digest={scopeDigest(latest)}
                approvals={approvals}
                members={members}
                canApprove={can(ctx.role, "framework.approve")}
                action={decideAction.bind(null, slug, "scope_assessment", latest.id)}
              />
            </div>
          )}
        </section>
        {history.length > 1 && (
          <section className="rs-card" aria-labelledby="hist">
            <header><h2 id="hist">History</h2></header>
            <ol className="rs-timeline" style={{ padding: 16 }}>
              {history.slice(1).map((h) => <li key={h.id}>{OUTCOME[h.outcome][0]} · <When date={h.createdAt} time /> · {members.get(h.actorUserId) ?? "former member"}</li>)}
            </ol>
          </section>
        )}
      </div>
    </div>
  );
}
