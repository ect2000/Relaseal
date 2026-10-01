import Link from "next/link";
import { Brand } from "@/components/ui";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { login, signup } from "./actions";
import { env, productConfigured } from "@/server/env";
import "../app/product.css";

function NotConfigured() {
  return (
    <p className="rs-alert info">
      The product workspace is not configured on this deployment. Explore the <Link className="rs-link" href="/demo">interactive demo</Link> or{" "}
      <Link className="rs-link" href="/pilot">join the founding pilot</Link>.
    </p>
  );
}

export function LoginPage({ next }: { next?: string }) {
  const configured = productConfigured();
  return (
    <main id="main" className="rs-auth">
      <div className="rs-auth-card">
        <Brand />
        <h1 className="rs-h1">Sign in</h1>
        <p className="rs-sub" style={{ marginBottom: 20 }}>Release Passports for your products.</p>
        {!configured ? (
          <NotConfigured />
        ) : (
          <ActionForm action={login}>
            <input type="hidden" name="next" value={next ?? "/app"} />
            <label className="rs-field">
              <span>Email</span>
              <input className="rs-input" type="email" name="email" autoComplete="email" required />
            </label>
            <label className="rs-field">
              <span>Password</span>
              <input className="rs-input" type="password" name="password" autoComplete="current-password" required />
            </label>
            <SubmitButton pendingLabel="Signing in…">Sign in</SubmitButton>
          </ActionForm>
        )}
        {configured && env().ALLOW_SIGNUP === "true" && (
          <p className="rs-sub rs-small" style={{ marginTop: 18 }}>
            New to Relaseal? <Link className="rs-link" href="/signup">Create an account</Link>
          </p>
        )}
      </div>
    </main>
  );
}

export function SignupPage() {
  const configured = productConfigured();
  const open = configured && env().ALLOW_SIGNUP === "true";
  return (
    <main id="main" className="rs-auth">
      <div className="rs-auth-card">
        <Brand />
        <h1 className="rs-h1">Create your workspace</h1>
        <p className="rs-sub" style={{ marginBottom: 20 }}>Generate your first Release Passport from a real repository.</p>
        {!configured ? (
          <NotConfigured />
        ) : !open ? (
          <p className="rs-alert info">Sign-up is invitation-only during the founding pilot.</p>
        ) : (
          <ActionForm action={signup}>
            <label className="rs-field">
              <span>Name</span>
              <input className="rs-input" name="name" autoComplete="name" required maxLength={120} />
            </label>
            <label className="rs-field">
              <span>Work email</span>
              <input className="rs-input" type="email" name="email" autoComplete="email" required />
            </label>
            <label className="rs-field">
              <span>Password</span>
              <input className="rs-input" type="password" name="password" autoComplete="new-password" minLength={12} required />
              <small>At least 12 characters.</small>
            </label>
            <SubmitButton pendingLabel="Creating…">Create account</SubmitButton>
          </ActionForm>
        )}
        <p className="rs-sub rs-small" style={{ marginTop: 18 }}>
          Already have an account? <Link className="rs-link" href="/login">Sign in</Link>
        </p>
      </div>
    </main>
  );
}
