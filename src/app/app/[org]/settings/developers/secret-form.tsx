"use client";
import { useActionState } from "react";
import { SubmitButton, CopyButton } from "@/components/app/forms";
import type { SecretState } from "./actions";

/** Form whose action returns a one-time secret, shown until the page reloads. */
export function SecretForm({ action, children, submit }: { action: (s: SecretState, d: FormData) => Promise<SecretState>; children: React.ReactNode; submit: string }) {
  const [state, run] = useActionState(action, null);
  return (
    <form action={run} className="rs-form">
      {children}
      <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Creating…">{submit}</SubmitButton></div>
      <div aria-live="polite">
        {state?.message && <p className={`rs-alert ${state.ok ? "ok" : "error"}`}>{state.message}</p>}
        {state?.secret && (
          <div className="rs-row" style={{ flexWrap: "nowrap" }}>
            <code className="rs-input rs-mono rs-break" style={{ flex: 1 }}>{state.secret}</code>
            <CopyButton value={state.secret} />
          </div>
        )}
      </div>
    </form>
  );
}
