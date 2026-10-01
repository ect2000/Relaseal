"use client";
import { useActionState } from "react";
import { SubmitButton, CopyButton } from "@/components/app/forms";
import { confirmMfaAction, disableMfaAction, startMfaAction, changePasswordAction } from "./actions";

export function MfaPanel({ enabled }: { enabled: boolean }) {
  const [start, runStart] = useActionState(startMfaAction, null);
  const [confirm, runConfirm] = useActionState(confirmMfaAction, null);
  const [disable, runDisable] = useActionState(disableMfaAction, null);
  if (confirm?.codes)
    return (
      <div className="rs-stack">
        <p className="rs-alert ok">{confirm.message}</p>
        <pre className="rs-input rs-mono">{confirm.codes.join("\n")}</pre>
        <CopyButton value={confirm.codes.join("\n")} label="Copy codes" />
      </div>
    );
  if (enabled)
    return (
      <form action={runDisable} className="rs-form">
        <p className="rs-small" style={{ margin: 0 }}><span className="rs-chip ok">On</span> Sign-in requires a code from your authenticator app.</p>
        <label className="rs-field"><span>Code to turn off</span><input className="rs-input rs-mono" name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={20} /></label>
        <div className="rs-row"><SubmitButton className="rs-btn danger" pendingLabel="…">Turn off two-factor authentication</SubmitButton></div>
        {disable?.message && <p className={`rs-alert ${disable.ok ? "ok" : "error"}`}>{disable.message}</p>}
      </form>
    );
  return (
    <div className="rs-stack">
      {!start?.secret ? (
        <form action={runStart} className="rs-form">
          <p className="rs-small" style={{ margin: 0 }}><span className="rs-chip warn">Off</span> Protect your account with an authenticator app (TOTP).</p>
          <div className="rs-row"><SubmitButton pendingLabel="…">Set up two-factor authentication</SubmitButton></div>
          {start?.message && !start.ok && <p className="rs-alert error">{start.message}</p>}
        </form>
      ) : (
        <form action={runConfirm} className="rs-form">
          <p className="rs-small" style={{ margin: 0 }}>{start.message}</p>
          <div className="rs-row" style={{ flexWrap: "nowrap" }}>
            <code className="rs-input rs-mono rs-break" style={{ flex: 1 }}>{start.secret}</code>
            <CopyButton value={start.secret} label="Copy key" />
          </div>
          <a className="rs-link rs-small" href={start.uri}>Open in authenticator app</a>
          <label className="rs-field"><span>6-digit code</span><input className="rs-input rs-mono" name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={6} /></label>
          <div className="rs-row"><SubmitButton pendingLabel="Verifying…">Confirm</SubmitButton></div>
          {confirm?.message && !confirm.ok && <p className="rs-alert error">{confirm.message}</p>}
        </form>
      )}
    </div>
  );
}

export function PasswordPanel() {
  const [state, run] = useActionState(changePasswordAction, null);
  return (
    <form action={run} className="rs-form">
      <label className="rs-field"><span>Current password</span><input className="rs-input" type="password" name="current" autoComplete="current-password" required /></label>
      <label className="rs-field"><span>New password</span><input className="rs-input" type="password" name="next" autoComplete="new-password" minLength={12} required /></label>
      <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Saving…">Change password</SubmitButton></div>
      {state?.message && <p className={`rs-alert ${state.ok ? "ok" : "error"}`}>{state.message}</p>}
    </form>
  );
}
