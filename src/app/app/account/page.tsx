import Link from "next/link";
import { Brand } from "@/components/ui";
import { requireUser, userOrganizations } from "@/server/auth/guard";
import { MfaPanel, PasswordPanel } from "./mfa-panel";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { languageAction, notifyPreferenceAction } from "./actions";
import { getLocale, getT } from "@/server/i18n";
import { env } from "@/server/env";

export const metadata = { title: "Account" };

export default async function Account({ searchParams }: { searchParams: Promise<{ mfa?: string; org?: string }> }) {
  const user = await requireUser();
  const { mfa, org } = await searchParams;
  const orgs = await userOrganizations(user.id);
  const back = orgs.find((o) => o.slug === org) ?? orgs[0];
  const t = await getT();
  const locale = await getLocale();
  return (
    <main id="main" className="rs-auth" style={{ alignItems: "start", paddingTop: 48 }}>
      <div className="rs-stack" style={{ width: "min(560px, 100%)" }}>
        <Brand />
        <div className="rs-row" style={{ justifyContent: "space-between" }}>
          <h1 className="rs-h1">{t("Account")}</h1>
          {back && user.mfa && <Link className="rs-link rs-small" href={`/app/${back.slug}`}>Back to {back.name}</Link>}
        </div>
        <p className="rs-sub" style={{ margin: 0 }}>{user.name} · {user.email}</p>
        {mfa === "required" && !user.mfa && (
          <p className="rs-alert warn">{back?.name ?? "This organization"} requires two-factor authentication. Set it up to continue.</p>
        )}
        <section className="rs-card" aria-labelledby="mfa">
          <header><h2 id="mfa">{t("Two-factor authentication")}</h2></header>
          <div className="rs-body"><MfaPanel enabled={user.mfa} /></div>
        </section>
        <section className="rs-card" aria-labelledby="notify">
          <header><h2 id="notify">{t("Email notifications")}</h2>{!(env().RESEND_API_KEY && env().EMAIL_FROM) && <span className="rs-chip">{t("Not configured on this deployment")}</span>}</header>
          <div className="rs-body rs-stack">
            <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Critical/high findings, new incident cases, Article 14 deadline reminders and support-period expiry. Sent to Owners, Admins and Security members.")}</p>
            {orgs.map((o) => (
              <ActionForm key={o.slug} action={notifyPreferenceAction.bind(null, o.slug, !o.notifyEmail)} className="rs-row">
                <span className="rs-small" style={{ flex: 1 }}>{o.name} <span className={`rs-chip ${o.notifyEmail ? "ok" : ""}`}>{o.notifyEmail ? "on" : "off"}</span></span>
                <SubmitButton className="rs-btn sm" pendingLabel="…">{o.notifyEmail ? "Turn off" : "Turn on"}</SubmitButton>
              </ActionForm>
            ))}
          </div>
        </section>
        <section className="rs-card" aria-labelledby="lang">
          <header><h2 id="lang">{t("Language")}</h2></header>
          <div className="rs-body rs-row">
            <ActionForm action={languageAction.bind(null, "es")} className="rs-row"><SubmitButton className={`rs-btn sm${locale === "es" ? " primary" : ""}`} pendingLabel="…">Español</SubmitButton></ActionForm>
            <ActionForm action={languageAction.bind(null, "en")} className="rs-row"><SubmitButton className={`rs-btn sm${locale === "en" ? " primary" : ""}`} pendingLabel="…">English</SubmitButton></ActionForm>
          </div>
        </section>
        <section className="rs-card" aria-labelledby="pw">
          <header><h2 id="pw">{t("Password")}</h2></header>
          <div className="rs-body"><PasswordPanel /></div>
        </section>
      </div>
    </main>
  );
}
