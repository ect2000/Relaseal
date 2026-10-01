"use client";
import { useActionState, useEffect, useRef } from "react";
import { useFormStatus } from "react-dom";

export type ActionState = { ok: boolean; message?: string; at?: number } | null;
type Action = (state: ActionState, data: FormData) => Promise<ActionState>;

export function SubmitButton({
  children,
  pendingLabel = "Working…",
  className = "rs-btn primary",
  name,
  value,
}: {
  children: React.ReactNode;
  pendingLabel?: string;
  className?: string;
  name?: string;
  value?: string;
}) {
  const { pending } = useFormStatus();
  return (
    <button type="submit" className={className} disabled={pending} aria-disabled={pending} name={name} value={value}>
      {pending ? pendingLabel : children}
    </button>
  );
}

/** Form bound to a server action; renders the action's message accessibly. */
export function ActionForm({
  action,
  children,
  className = "rs-form",
  resetOnSuccess = false,
  encType,
}: {
  action: Action;
  children: React.ReactNode;
  className?: string;
  resetOnSuccess?: boolean;
  encType?: "multipart/form-data";
}) {
  const [state, formAction] = useActionState(action, null);
  const ref = useRef<HTMLFormElement>(null);
  useEffect(() => {
    if (state?.ok && resetOnSuccess) ref.current?.reset();
  }, [state, resetOnSuccess]);
  return (
    <form ref={ref} action={formAction} className={className} encType={encType}>
      {children}
      <div aria-live="polite">
        {state?.message && <p className={`rs-alert ${state.ok ? "ok" : "error"}`}>{state.message}</p>}
      </div>
    </form>
  );
}

/** Shows the justification field only for "not affected" decisions. */
export function DecisionFields({ justifications, allowDecide }: { justifications: [string, string][]; allowDecide: boolean }) {
  const statusRef = useRef<HTMLSelectElement>(null);
  const justRef = useRef<HTMLLabelElement>(null);
  const sync = () => {
    if (justRef.current && statusRef.current) justRef.current.hidden = statusRef.current.value !== "NOT_AFFECTED";
  };
  useEffect(() => {
    sync();
    // React resets forms after a successful action; re-evaluate visibility afterwards.
    const form = statusRef.current?.form;
    const onReset = () => setTimeout(sync, 0);
    form?.addEventListener("reset", onReset);
    return () => form?.removeEventListener("reset", onReset);
  }, []);
  return (
    <>
      <label className="rs-field">
        <span>Decision</span>
        <select ref={statusRef} name="status" className="rs-select" onChange={sync} defaultValue="UNDER_REVIEW">
          <option value="UNDER_REVIEW">Under review (under investigation)</option>
          <option value="AFFECTED">Affected — remediation planned</option>
          <option value="FIXED">Fixed</option>
          <option value="NOT_AFFECTED" disabled={!allowDecide}>Not affected{allowDecide ? "" : " (Security/Admin)"}</option>
          <option value="ACCEPTED_RISK" disabled={!allowDecide}>Accepted risk{allowDecide ? "" : " (Security/Admin)"}</option>
        </select>
      </label>
      <label className="rs-field" ref={justRef} hidden>
        <span>VEX justification</span>
        <select name="justification" className="rs-select" defaultValue="">
          <option value="">Select…</option>
          {justifications.map(([v, l]) => (
            <option key={v} value={v}>
              {l}
            </option>
          ))}
        </select>
      </label>
    </>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  return (
    <button
      type="button"
      className="rs-btn sm ghost"
      onClick={(e) => {
        const btn = e.currentTarget;
        navigator.clipboard?.writeText(value).then(() => {
          btn.textContent = "Copied";
          setTimeout(() => (btn.textContent = label), 1500);
        });
      }}
    >
      {label}
    </button>
  );
}
