import Link from "next/link";
import { Brand } from "@/components/ui";
import { requireUser, userOrganizations } from "@/server/auth/guard";
import { MfaPanel, PasswordPanel } from "./mfa-panel";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { notifyPreferenceAction } from "./actions";
import { env } from "@/server/env";

export const metadata = { title: "Account" };

export default async function Account({ searchParams }: { searchParams: Promise<{ mfa?: string; org?: string }> }) {
  const user = await requireUser();
  const { mfa, org } = await searchParams;
  const orgs = await userOrganizations(user.id);
  const back = orgs.find((o) => o.slug === org) ?? orgs[0];
  return (
    <main id="main" className="rs-auth" style={{ alignItems: "start", paddingTop: 48 }}>
      <div className="rs-stack" style={{ width: "min(560px, 100%)" }}>
        <Brand />
        <div className="rs-row" style={{ justifyContent: "space-between" }}>
          <h1 className="rs-h1">Account</h1>
          {back && user.mfa && <Link className="rs-link rs-small" href={`/app/${back.slug}`}>Back to {back.name}</Link>}
        </div>
        <p className="rs-sub" style={{ margin: 0 }}>{user.name} · {user.email}</p>
        {mfa === "required" && !user.mfa && (
          <p className="rs-alert warn">{back?.name ?? "This organization"} requires two-factor authentication. Set it up to continue.</p>
        )}
        <section className="rs-card" aria-labelledby="mfa">
          <header><h2 id="mfa">Two-factor authentication</h2></header>
          <div className="rs-body"><MfaPanel enabled={user.mfa} /></div>
        </section>
        <section className="rs-card" aria-labelledby="notify">
          <header><h2 id="notify">Email notifications</h2>{!(env().RESEND_API_KEY && env().EMAIL_FROM) && <span className="rs-chip">Not configured on this deployment</span>}</header>
          <div className="rs-body rs-stack">
            <p className="rs-small rs-muted" style={{ margin: 0 }}>Critical/high findings, new incident cases, Article 14 deadline reminders and support-period expiry. Sent to Owners, Admins and Security members.</p>
            {orgs.map((o) => (
              <ActionForm key={o.slug} action={notifyPreferenceAction.bind(null, o.slug, !o.notifyEmail)} className="rs-row">
                <span className="rs-small" style={{ flex: 1 }}>{o.name} <span className={`rs-chip ${o.notifyEmail ? "ok" : ""}`}>{o.notifyEmail ? "on" : "off"}</span></span>
                <SubmitButton className="rs-btn sm" pendingLabel="…">{o.notifyEmail ? "Turn off" : "Turn on"}</SubmitButton>
              </ActionForm>
            ))}
          </div>
        </section>
        <section className="rs-card" aria-labelledby="pw">
          <header><h2 id="pw">Password</h2></header>
          <div className="rs-body"><PasswordPanel /></div>
        </section>
      </div>
    </main>
  );
}
