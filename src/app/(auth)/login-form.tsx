"use client";
import { startTransition, useActionState } from "react";
import type { LoginState } from "./actions";

/** Sign-in form; reveals the authenticator-code field when the account uses MFA. */
export function LoginForm({ action, next }: { action: (s: LoginState, d: FormData) => Promise<LoginState>; next: string }) {
  const [state, run, pending] = useActionState(action, null);
  return (
    <form
      className="rs-form"
      onSubmit={(e) => {
        // Submit without React's automatic form reset so email and password survive the
        // second-factor step.
        e.preventDefault();
        const data = new FormData(e.currentTarget);
        startTransition(() => run(data));
      }}
    >
      <input type="hidden" name="next" value={next} />
      <label className="rs-field">
        <span>Email</span>
        <input className="rs-input" type="email" name="email" autoComplete="email" required />
      </label>
      <label className="rs-field">
        <span>Password</span>
        <input className="rs-input" type="password" name="password" autoComplete="current-password" required />
      </label>
      {state?.mfa && (
        <label className="rs-field">
          <span>Authentication code</span>
          <input className="rs-input rs-mono" name="code" inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={20} required />
          <small>6-digit code from your authenticator app, or a recovery code.</small>
        </label>
      )}
      <button type="submit" className="rs-btn primary" disabled={pending}>{pending ? "Signing in…" : "Sign in"}</button>
      <div aria-live="polite">
        {state?.message && <p className={`rs-alert ${state.mfa && !state.message.includes("not valid") ? "info" : "error"}`}>{state.message}</p>}
        {state?.sso && <p><a className="rs-btn primary" href={state.sso}>Continue with single sign-on</a></p>}
      </div>
    </form>
  );
}
