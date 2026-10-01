import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { answer, EXAMPLES } from "@/server/assistant/query";
import { aiProvider } from "@/server/assistant/ai";
import { AiDraft } from "./ai-draft";
import { draftAnswerAction } from "./actions";

export const metadata = { title: "Ask Relaseal" };

export default async function Assistant({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ q?: string }> }) {
  const { org: slug } = await params;
  const { q = "" } = await searchParams;
  const ctx = await requireOrg(slug);
  const question = q.trim().slice(0, 500);
  const result = question ? await withOrg(ctx.org.id, (tx) => answer(tx, slug, question)) : null;
  const ai = aiProvider();
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Ask Relaseal</h1>
          <p className="rs-sub">Questions answered from your evidence graph. Every answer lists the records it comes from.</p>
        </div>
        <span className={`rs-chip ${ai ? "info" : ""}`}>{ai ? `AI drafts: ${ai.model}` : "AI disabled — deterministic answers only"}</span>
      </div>
      <form action="" role="search" className="rs-row">
        <label className="sr-only" htmlFor="aq">Question</label>
        <input id="aq" className="rs-input" name="q" defaultValue={question} placeholder="Which releases are affected by CVE-2021-23337?" style={{ flex: 1 }} />
        <button className="rs-btn primary" type="submit">Ask</button>
      </form>
      {!result && (
        <div className="rs-row" style={{ gap: 6 }}>
          {EXAMPLES.map((e) => <Link key={e} className="rs-chip" href={`?q=${encodeURIComponent(e)}`}>{e}</Link>)}
        </div>
      )}
      {result && (
        <>
          <section className="rs-card" aria-labelledby="ans">
            <header><h2 id="ans">{result.title}</h2><span className="rs-mono rs-small rs-muted">{result.intent}</span></header>
            <div className="rs-body"><p className="rs-small" style={{ margin: 0, color: "inherit" }}>{result.summary}</p></div>
            {result.records.length > 0 && (
              <table className="rs-table stack">
                <thead><tr><th>Ref</th><th>Record</th><th>Facts</th></tr></thead>
                <tbody>
                  {result.records.map((r) => (
                    <tr key={r.ref} id={`rec-${r.ref}`}>
                      <td data-label="Ref" className="rs-mono">{r.ref}</td>
                      <td data-label="Record"><Link className="rs-link" href={r.href}>{r.label}</Link></td>
                      <td data-label="Facts" className="rs-small rs-muted rs-break">
                        {Object.entries(r.facts).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}: ${v}`).join(" · ")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          {ai && result.records.length > 0 && (
            <AiDraft action={draftAnswerAction.bind(null, slug, question)} labels={Object.fromEntries(result.records.map((r) => [r.ref, r.label]))} />
          )}
        </>
      )}
    </div>
  );
}
