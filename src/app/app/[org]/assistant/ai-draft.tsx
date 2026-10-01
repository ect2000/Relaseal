"use client";
import { useActionState } from "react";
import type { AiState } from "./actions";

export function AiDraft({ action, labels }: { action: (s: AiState, d: FormData) => Promise<AiState>; labels: Record<string, string> }) {
  const [state, run, pending] = useActionState(action, null);
  return (
    <section className="rs-card" aria-labelledby="ai">
      <header>
        <h2 id="ai">AI draft</h2>
        <span className="rs-chip warn">Draft — verify against the cited records</span>
      </header>
      <div className="rs-body rs-stack">
        <form action={run}>
          <button className="rs-btn" type="submit" disabled={pending}>{pending ? "Drafting…" : "Draft an answer from these records"}</button>
        </form>
        <div aria-live="polite">
          {state?.message && <p className="rs-alert error">{state.message}</p>}
          {state?.answer && (
            <div className="rs-stack" style={{ gap: 8 }}>
              <p className="rs-small" style={{ color: "inherit", whiteSpace: "pre-wrap", margin: 0 }}>{state.answer}</p>
              <span className="rs-row" style={{ gap: 4 }}>
                {(state.citations ?? []).map((c) => <a key={c} href={`#rec-${c}`} className="rs-chip info" title={labels[c]}>{c}</a>)}
                {!state.citations?.length && <span className="rs-chip bad">No valid citations — do not rely on this text</span>}
              </span>
              <span className="rs-small rs-muted">Model {state.model}. Stored as a draft in the audit trail.</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
