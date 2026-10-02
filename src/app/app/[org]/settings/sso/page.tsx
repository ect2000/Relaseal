import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { ssoSettings, txtRecord } from "@/server/services/sso-admin";
import { oidcRedirectUri, samlAcsUrl, samlSpEntityId } from "@/server/auth/sso";
import { siteUrl } from "@/lib/site";
import { ActionForm, CopyButton, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { SecretForm } from "../developers/secret-form";
import { addDomainAction, createScimTokenAction, removeDomainAction, revokeScimTokenAction, saveSsoAction, verifyDomainAction } from "./actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Single sign-on" };

function Copyable({ label, value }: { label: string; value: string }) {
  return (
    <div className="rs-stack" style={{ gap: 4 }}>
      <span className="rs-small rs-muted">{label}</span>
      <div className="rs-row" style={{ flexWrap: "nowrap" }}>
        <code className="rs-input rs-mono rs-small rs-break" style={{ flex: 1, minWidth: 0, height: "auto", padding: "6px 10px" }}>{value}</code>
        <CopyButton value={value} />
      </div>
    </div>
  );
}

export default async function SsoSettings({ params }: { params: Promise<{ org: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const { conn, domains, tokens } = await withOrg(ctx.org.id, (tx) => ssoSettings(tx));
  const verified = domains.filter((d) => d.verifiedAt);
  const protocol = conn?.protocol ?? "oidc";
  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/settings`}>{t("Settings")}</Link><span aria-hidden>/</span><span aria-current="page">{t("Single sign-on")}</span></nav>
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Single sign-on &amp; provisioning")}</h1>
          <p className="rs-sub">
            {t("OIDC or SAML with Microsoft Entra ID, Okta, Google Workspace, Keycloak and others; SCIM provisioning. SSO signs in only addresses of domains you verify.")}
          </p>
        </div>
        <span className={`rs-chip ${conn?.enabled ? "ok" : ""}`}>{conn?.enabled ? `${protocol.toUpperCase()} enabled${conn.enforce ? " · enforced" : ""}` : "not enabled"}</span>
      </div>
      {!manage && <p className="rs-alert info">{t("Only admins can change single sign-on.")}</p>}

      <section className="rs-card" aria-labelledby="dom">
        <header><h2 id="dom">1. Verified domains</h2></header>
        <div className="rs-body rs-stack" style={{ gap: 10 }}>
          {domains.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Add your email domain (e.g. acme.com) and publish a DNS TXT record to prove you control it.")}</p>}
          {domains.map((d) => (
            <div key={d.domain} className="rs-stack" style={{ gap: 6, paddingBottom: 8, borderBottom: "1px solid var(--line-soft)" }}>
              <div className="rs-row" style={{ justifyContent: "space-between" }}>
                <strong className="rs-mono">{d.domain}</strong>
                {d.verifiedAt ? <span className="rs-chip ok">verified <When date={d.verifiedAt} /></span> : <span className="rs-chip warn">pending</span>}
              </div>
              {!d.verifiedAt && (
                <>
                  <Copyable label={`TXT record at _relaseal-verification.${d.domain}`} value={txtRecord(d.verificationToken)} />
                  {manage && (
                    <ActionForm action={verifyDomainAction.bind(null, slug, d.domain)} className="rs-row">
                      <SubmitButton className="rs-btn sm" pendingLabel={t("Checking DNS…")}>{t("Verify")}</SubmitButton>
                    </ActionForm>
                  )}
                </>
              )}
              {manage && (
                <ActionForm action={removeDomainAction.bind(null, slug, d.domain)} className="rs-row">
                  <SubmitButton className="rs-btn sm ghost" pendingLabel="…">{t("Remove")}</SubmitButton>
                </ActionForm>
              )}
            </div>
          ))}
          {manage && (
            <ActionForm action={addDomainAction.bind(null, slug)} resetOnSuccess className="rs-row">
              <input className="rs-input" name="domain" required placeholder="acme.com" aria-label={t("Domain")} style={{ flex: 1, minWidth: 0 }} />
              <SubmitButton className="rs-btn" pendingLabel="…">{t("Add domain")}</SubmitButton>
            </ActionForm>
          )}
        </div>
      </section>

      <section className="rs-card" aria-labelledby="idp">
        <header><h2 id="idp">2. Identity provider</h2></header>
        <div className="rs-body rs-grid cols-2">
          <div className="rs-stack" style={{ gap: 10 }}>
            <strong className="rs-small">{t("Values for your identity provider")}</strong>
            <Copyable label={t("OIDC redirect URI")} value={oidcRedirectUri()} />
            <Copyable label={t("SAML ACS (reply) URL")} value={samlAcsUrl(slug)} />
            <Copyable label={t("SAML SP entity ID / metadata")} value={samlSpEntityId(slug)} />
            <Copyable label={t("Sign-in URL for your users")} value={`${siteUrl()}/api/sso/start?org=${slug}`} />
            <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("SAML: send the email as NameID (emailAddress) or an email attribute; sign assertions with SHA-256.")}</p>
          </div>
          <ActionForm action={saveSsoAction.bind(null, slug)}>
            <label className="rs-field"><span>{t("Protocol")}</span>
              <select className="rs-select" name="protocol" defaultValue={protocol} disabled={!manage}>
                <option value="oidc">OpenID Connect</option>
                <option value="saml">SAML 2.0</option>
              </select>
            </label>
            <fieldset className="rs-stack" style={{ border: "1px solid var(--line-soft)", borderRadius: 6, padding: 10, gap: 8 }}>
              <legend className="rs-small">OpenID Connect</legend>
              <label className="rs-field"><span>{t("Issuer URL")}</span><input className="rs-input rs-mono" name="issuer" defaultValue={conn?.issuer ?? ""} placeholder="https://login.microsoftonline.com/<tenant>/v2.0" disabled={!manage} /></label>
              <label className="rs-field"><span>{t("Client ID")}</span><input className="rs-input rs-mono" name="clientId" defaultValue={conn?.clientId ?? ""} disabled={!manage} /></label>
              <label className="rs-field"><span>Client secret {conn?.clientSecretEnc ? "(stored; leave empty to keep)" : ""}</span><input className="rs-input rs-mono" type="password" name="clientSecret" autoComplete="new-password" disabled={!manage} /></label>
            </fieldset>
            <fieldset className="rs-stack" style={{ border: "1px solid var(--line-soft)", borderRadius: 6, padding: 10, gap: 8 }}>
              <legend className="rs-small">SAML 2.0</legend>
              <label className="rs-field"><span>{t("IdP single sign-on URL")}</span><input className="rs-input rs-mono" name="idpEntryPoint" defaultValue={conn?.idpEntryPoint ?? ""} disabled={!manage} /></label>
              <label className="rs-field"><span>{t("IdP entity ID (optional)")}</span><input className="rs-input rs-mono" name="idpIssuer" defaultValue={conn?.idpIssuer ?? ""} disabled={!manage} /></label>
              <label className="rs-field"><span>IdP signing certificate {conn?.idpCertificate ? "(stored; paste to replace)" : ""}</span><textarea className="rs-textarea rs-mono" name="idpCertificate" placeholder="-----BEGIN CERTIFICATE-----" disabled={!manage} /></label>
            </fieldset>
            <label className="rs-field"><span>{t("Role for new members (just-in-time)")}</span>
              <select className="rs-select" name="defaultRole" defaultValue={conn?.defaultRole ?? "VIEWER"} disabled={!manage}>
                {["VIEWER", "ENGINEER", "SECURITY", "ADMIN"].map((r) => <option key={r} value={r}>{r.toLowerCase()}</option>)}
              </select>
            </label>
            <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="jit" defaultChecked={conn?.jitProvisioning ?? true} disabled={!manage} /> {t("Create accounts on first sign-in (just-in-time)")}</label>
            <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="enforce" defaultChecked={conn?.enforce ?? false} disabled={!manage} /> {t("Require SSO for members (owners keep password access for emergencies)")}</label>
            <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="enabled" defaultChecked={conn?.enabled ?? false} disabled={!manage || !verified.length} /> Enable single sign-on{!verified.length ? " (verify a domain first)" : ""}</label>
            {manage && <div className="rs-row"><SubmitButton className="rs-btn primary" pendingLabel={t("Saving…")}>{t("Save")}</SubmitButton></div>}
          </ActionForm>
        </div>
      </section>

      <section className="rs-card" aria-labelledby="scim">
        <header><h2 id="scim">3. SCIM provisioning (optional)</h2></header>
        <div className="rs-body rs-stack" style={{ gap: 10 }}>
          <Copyable label={t("SCIM base URL (tenant URL)")} value={`${siteUrl()}/api/scim/v2`} />
          <p className="rs-small rs-muted" style={{ margin: 0 }}>
            {t("Users are created, updated and deactivated by your identity provider. Roles: send")} <span className="rs-mono">admin</span>, <span className="rs-mono">security</span>,{" "}
            <span className="rs-mono">engineer</span> or <span className="rs-mono">viewer</span> in <span className="rs-mono">roles</span>; otherwise the role above applies. Only verified domains.
          </p>
          {tokens.map((tok) => (
            <div key={tok.id} className="rs-row" style={{ justifyContent: "space-between" }}>
              <span className="rs-small"><span className="rs-mono">scim_{tok.prefix}_…</span> · created <When date={tok.createdAt} /> · last used <When date={tok.lastUsedAt} /></span>
              {tok.revokedAt ? <span className="rs-chip">revoked</span> : manage && (
                <ActionForm action={revokeScimTokenAction.bind(null, slug, tok.id)} className="rs-row"><SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">{t("Revoke")}</SubmitButton></ActionForm>
              )}
            </div>
          ))}
          {manage && (
            <SecretForm action={createScimTokenAction.bind(null, slug)} submit={t("Create SCIM token")}>
              <span className="rs-small rs-muted">{t("The token is shown once.")}</span>
            </SecretForm>
          )}
        </div>
      </section>
    </div>
  );
}
