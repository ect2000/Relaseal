import { requireOrg } from "@/server/auth/guard";
import { listMembers, listOrgInvitations } from "@/server/services/orgs";
import { can, ROLES } from "@/server/domain/roles";
import { env, githubAppConfigured } from "@/server/env";
import { ActionForm, CopyButton, SubmitButton } from "@/components/app/forms";
import { listConnections, webhookUrlFor } from "@/server/services/connections";
import { PROVIDERS, providerMeta } from "@/server/providers/registry";
import { ConnectProviderForm, RotateSecretForm, type ProviderOption } from "./connect-form";
import { connectProviderAction, disconnectConnectionAction, discoverySettingsAction, rotateWebhookSecretAction, updateConnectionTokenAction } from "./integration-actions";
import { oauthApps } from "@/server/oauth/apps";
import { pendingCounts } from "@/server/services/discovery";
import { getTracker } from "@/server/services/trackers";
import { withOrg } from "@/server/db/client";
import { removeTrackerAction, saveTrackerAction } from "../tracker-actions";
import { When } from "@/components/app/bits";
import { changeRoleAction, inviteMemberAction, requireMfaAction, revokeInvitationAction } from "../actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Settings" };

const OAUTH_ERRORS: Record<string, string> = {
  denied: "The authorization was cancelled in the code host.",
  forbidden: "Only admins can connect integrations.",
  not_configured: "One-click connection is not configured for that provider on this deployment.",
  invalid_org_url: "Enter your Azure DevOps organization URL, e.g. https://dev.azure.com/acme.",
  authorization_failed: "The code host did not accept the authorization. Try again.",
  invalid_state: "The authorization expired or was started in another browser. Try again.",
};

const ROLE_HELP: Record<string, string> = {
  OWNER: "Everything, including owners",
  ADMIN: "Members, integrations, all product work, approvals",
  SECURITY: "Product work, VEX assertions, risk reviews, approvals",
  ENGINEER: "Products, releases, SBOMs, triage",
  VIEWER: "Read-only",
};

export default async function Settings({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ github?: string; oauth_error?: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const { github, oauth_error: oauthError } = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const [members, connections, invites] = await Promise.all([
    listMembers(ctx.org.id),
    listConnections(ctx.org.id),
    manage ? listOrgInvitations(ctx.org.id) : Promise.resolve([]),
  ]);
  const appReady = githubAppConfigured();
  const apps = oauthApps();
  const pending = await pendingCounts(ctx.org.id);
  const tracker = await withOrg(ctx.org.id, (tx) => getTracker(tx));
  const providerOptions: ProviderOption[] = PROVIDERS.map(({ id, label, defaultBaseUrl, baseUrlEditable, baseUrlHint, tokenHelp, webhookHelp }) => ({ id, label, defaultBaseUrl, baseUrlEditable, baseUrlHint, tokenHelp, webhookHelp }));
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Settings")}</h1>
          <p className="rs-sub">{ctx.org.name} · <span className="rs-mono">{slug}</span> · <a className="rs-link" href={`/app/${slug}/settings/developers`}>{t("API &amp; webhooks")}</a> · <a className="rs-link" href={`/app/${slug}/settings/sso`}>{t("Single sign-on")}</a> · <a className="rs-link" href={`/app/${slug}/settings/billing`}>{t("Billing")}</a> · <a className="rs-link" href={`/app/${slug}/frameworks`}>{t("Frameworks")}</a></p>
        </div>
      </div>
      {github === "connected" && <p className="rs-alert ok">{t("GitHub App installation connected.")} <a className="rs-link" href={`/app/${slug}/repositories`}>{t("Import its repositories →")}</a></p>}
      {oauthError && <p className="rs-alert error">{OAUTH_ERRORS[oauthError] ?? "The connection could not be completed. Try again."}</p>}

      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="members">
          <header><h2 id="members">{t("Members")}</h2></header>
          <table className="rs-table stack">
            <thead><tr><th>{t("Name")}</th><th>{t("Role")}</th><th>{t("Since")}</th></tr></thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.userId}>
                  <td data-label={t("Name")}>{m.name} {m.mfa ? <span className="rs-chip ok">2FA</span> : <span className="rs-chip">no 2FA</span>}<div className="rs-small rs-muted">{m.email}</div></td>
                  <td data-label={t("Role")}>
                    {manage && m.userId !== ctx.user.id ? (
                      <ActionForm action={changeRoleAction.bind(null, slug, m.userId)} className="rs-row">
                        <select className="rs-select" name="role" defaultValue={m.role} aria-label={`Role for ${m.name}`} style={{ width: 130, height: 28, padding: "0 8px" }}>
                          {ROLES.map((r) => <option key={r} value={r}>{r.toLowerCase()}</option>)}
                        </select>
                        <SubmitButton className="rs-btn sm" pendingLabel="…">{t("Save")}</SubmitButton>
                      </ActionForm>
                    ) : (
                      <span className="rs-chip">{m.role.toLowerCase()}</span>
                    )}
                  </td>
                  <td data-label={t("Since")}><When date={m.since} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {manage && (
            <div className="rs-body" style={{ borderTop: "1px solid var(--line)" }}>
              {invites.length > 0 && (
                <div className="rs-stack" style={{ gap: 6, marginBottom: 14 }}>
                  <span className="rs-small rs-muted">{t("Pending invitations")}</span>
                  {invites.map((i) => (
                    <ActionForm key={i.id} action={revokeInvitationAction.bind(null, slug, i.id)} className="rs-row">
                      <span className="rs-small" style={{ flex: 1 }}>{i.emailNormalized} <span className="rs-chip">{i.role.toLowerCase()}</span></span>
                      <SubmitButton className="rs-btn sm ghost" pendingLabel="…">{t("Revoke")}</SubmitButton>
                    </ActionForm>
                  ))}
                </div>
              )}
              <ActionForm action={inviteMemberAction.bind(null, slug)} resetOnSuccess>
                <label className="rs-field">
                  <span>{t("Invite by email")}</span>
                  <input className="rs-input" name="email" type="email" required placeholder={t("colleague@company.com")} />
                  <small>{t("They accept the invitation after signing in (or signing up) with this email.")}</small>
                </label>
                <label className="rs-field">
                  <span>{t("Role")}</span>
                  <select className="rs-select" name="role" defaultValue="ENGINEER">
                    {ROLES.filter((r) => r !== "OWNER" || ctx.role === "OWNER").map((r) => <option key={r} value={r}>{r.toLowerCase()} — {t(ROLE_HELP[r])}</option>)}
                  </select>
                </label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Inviting…")}>{t("Invite")}</SubmitButton></div>
              </ActionForm>
            </div>
          )}
        </section>

        <section className="rs-card" aria-labelledby="integrations-title" id="integrations">
          <header><h2 id="integrations-title">{t("Integrations")}</h2></header>
          <div className="rs-body rs-stack">
            {connections.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("No integrations yet.")}</p>}
            {connections.map((c) => (
              <div key={c.id} className="rs-stack" style={{ gap: 6, paddingBottom: 10, borderBottom: "1px solid var(--line)" }}>
                <div className="rs-row" style={{ justifyContent: "space-between" }}>
                  <span style={{ minWidth: 0 }}>
                    {c.displayName}
                    {c.mode !== "public" && (
                      <div className="rs-small rs-muted rs-break">
                        {c.mode === "token" ? `${providerMeta(c.provider)?.label ?? c.provider} · ${c.baseUrl}` : "GitHub App"}
                        {c.externalAccount ? ` · ${c.externalAccount}` : ""}
                      </div>
                    )}
                  </span>
                  <span className={`rs-chip ${c.status === "active" ? "ok" : "warn"}`}>{c.status}</span>
                </div>
                {(c.mode === "token" || c.mode === "oauth" || c.mode === "github_app") && (
                  <div className="rs-row rs-small" style={{ justifyContent: "space-between" }}>
                    <span className="rs-muted">
                      {c.autoDiscover ? (c.autoImport ? "Imports new repositories automatically" : "Checks for new repositories every 6 h") : "Discovery paused"}
                      {c.discoverFilter ? ` · only ${c.discoverFilter}` : ""}
                    </span>
                    <a className="rs-link" href={`/app/${slug}/repositories?connection=${c.id}`}>
                      Repositories{(pending.get(c.id) ?? 0) > 0 ? ` (${pending.get(c.id)} new)` : ""} →
                    </a>
                  </div>
                )}
                {(c.mode === "token" || c.mode === "oauth" || c.mode === "github_app") && manage && (
                  <details>
                    <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>{t("Discovery &amp; webhooks")}</summary>
                    <ActionForm action={discoverySettingsAction.bind(null, slug, c.id)} className="rs-form" >
                      <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="autoDiscover" defaultChecked={c.autoDiscover} /> {t("Look for new repositories every 6 hours")}</label>
                      <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="autoImport" defaultChecked={c.autoImport} /> {t("Import new repositories automatically (one product each)")}</label>
                      {c.mode !== "github_app" && (
                        <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="manageWebhooks" defaultChecked={c.manageWebhooks} /> {t("Create webhooks on imported repositories")}</label>
                      )}
                      <label className="rs-field">
                        <span>{t("Only these groups / workspaces / projects (optional)")}</span>
                        <input className="rs-input rs-mono" name="discoverFilter" defaultValue={c.discoverFilter ?? ""} placeholder="acme/platform, acme/firmware" maxLength={500} />
                      </label>
                      <div className="rs-row"><SubmitButton className="rs-btn sm" pendingLabel={t("Saving…")}>{t("Save")}</SubmitButton></div>
                    </ActionForm>
                  </details>
                )}
                {(c.mode === "token" || c.mode === "oauth") && (
                  <>
                    <span className="rs-small rs-muted">{t("Verified")} <When date={c.lastVerifiedAt} time /></span>
                    {c.lastError && <p className="rs-alert error" style={{ margin: 0 }}>{c.lastError}</p>}
                    <div className="rs-row" style={{ flexWrap: "nowrap" }}>
                      <code className="rs-input rs-mono rs-break rs-small" style={{ flex: 1, minWidth: 0 }}>{webhookUrlFor(c)}</code>
                      <CopyButton value={webhookUrlFor(c)} />
                    </div>
                    {manage && (
                      <details>
                        <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>{t("Manage")}</summary>
                        <div className="rs-stack" style={{ gap: 10, marginTop: 8 }}>
                          {c.mode === "oauth" ? (
                            <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Authorized with OAuth; tokens refresh automatically. To authorize again, use the connect button for this provider.")}</p>
                          ) : (
                          <ActionForm action={updateConnectionTokenAction.bind(null, slug, c.id)} resetOnSuccess>
                            <label className="rs-field">
                              <span>{t("Replace token")}</span>
                              <input className="rs-input rs-mono" name="token" type="password" required minLength={8} autoComplete="new-password" />
                            </label>
                            <div className="rs-row"><SubmitButton className="rs-btn sm" pendingLabel={t("Verifying…")}>{t("Update token")}</SubmitButton></div>
                          </ActionForm>
                          )}
                          <RotateSecretForm action={rotateWebhookSecretAction.bind(null, slug, c.id)} />
                          <ActionForm action={disconnectConnectionAction.bind(null, slug, c.id)} className="rs-row">
                            <SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">{t("Disconnect")}</SubmitButton>
                          </ActionForm>
                        </div>
                      </details>
                    )}
                  </>
                )}
              </div>
            ))}
            {manage && apps.length > 0 && (
              <div className="rs-card pad rs-stack" style={{ background: "var(--panel2)", gap: 10 }}>
                <strong className="rs-small" style={{ fontWeight: 600 }}>{t("One-click connect")}</strong>
                <p className="rs-small rs-muted" style={{ margin: 0 }}>
                  {t("Sign in to your code host and approve read access. Relaseal lists your repositories right away so you can import them.")}
                </p>
                {apps.map((a) => (
                  <form key={a.provider} method="get" action={`/api/integrations/oauth/${a.provider}/start`} className="rs-stack" style={{ gap: 6 }}>
                    <input type="hidden" name="org" value={slug} />
                    {a.baseUrl === null && (
                      <label className="rs-field" style={{ margin: 0 }}>
                        <span>{t("Azure DevOps organization URL")}</span>
                        <input className="rs-input rs-mono" name="org_url" type="url" required placeholder="https://dev.azure.com/your-organization" />
                      </label>
                    )}
                    <div className="rs-row" style={{ justifyContent: "space-between" }}>
                      <label className="rs-row rs-small" style={{ gap: 6 }} title={a.hooksNote}>
                        <input type="checkbox" name="hooks" value="1" defaultChecked /> {t("Create webhooks automatically")}
                      </label>
                      <button className="rs-btn primary" type="submit">Connect with {a.label}</button>
                    </div>
                  </form>
                ))}
              </div>
            )}
            {manage ? (
              <div className="rs-card pad" style={{ background: "var(--panel2)" }}>
                <strong className="rs-small" style={{ fontWeight: 600 }}>{apps.length ? t("Or connect with an access token") : t("Connect a code host")}</strong>
                <p className="rs-small rs-muted" style={{ margin: "4px 0 10px" }}>
                  {t("GitLab (cloud or self-managed), Bitbucket Cloud and Data Center, Azure DevOps, Gitea/Forgejo and GitHub Enterprise Server. Releases, tags, CI results and artifacts are read with a read-only token; webhooks capture each new release automatically.")}
                </p>
                <ConnectProviderForm action={connectProviderAction.bind(null, slug)} providers={providerOptions} />
              </div>
            ) : (
              <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Ask an admin to connect GitLab, Bitbucket, Azure DevOps or Gitea.")}</p>
            )}
            <div className="rs-card pad rs-stack" style={{ background: "var(--panel2)", gap: 8 }}>
              <strong className="rs-small" style={{ fontWeight: 600 }}>{t("Issue tracker (Jira / Linear)")}</strong>
              {tracker ? (
                <p className="rs-small" style={{ margin: 0 }}>
                  <span className="rs-chip ok">{tracker.provider === "jira" ? "Jira" : "Linear"}</span> {tracker.projectKey}
                  {tracker.baseUrl ? ` · ${tracker.baseUrl}` : ""}
                  {tracker.autoCreateSeverity ? ` · issues created automatically for new ${tracker.autoCreateSeverity === "HIGH" ? "critical and high" : "critical"} findings` : ""}
                </p>
              ) : (
                <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Create issues from findings, risks and incident cases; their status is shown in Relaseal.")}</p>
              )}
              {manage && (
                <ActionForm action={saveTrackerAction.bind(null, slug)}>
                  <div className="rs-grid cols-2">
                    <label className="rs-field"><span>{t("Tracker")}</span>
                      <select className="rs-select" name="provider" defaultValue={tracker?.provider ?? "jira"}>
                        <option value="jira">Jira (Cloud or Data Center)</option>
                        <option value="linear">Linear</option>
                      </select>
                    </label>
                    <label className="rs-field"><span>{t("Jira URL (Jira only)")}</span><input className="rs-input rs-mono" name="baseUrl" defaultValue={tracker?.baseUrl ?? ""} placeholder="https://acme.atlassian.net" /></label>
                    <label className="rs-field"><span>{t("Project key (Jira: SEC or SEC/Bug) or team key (Linear)")}</span><input className="rs-input rs-mono" name="projectKey" required defaultValue={tracker?.projectKey ?? ""} /></label>
                    <label className="rs-field"><span>{t("Credential")} {tracker ? t("(stored; leave empty to keep)") : ""}</span><input className="rs-input rs-mono" type="password" name="credential" autoComplete="new-password" placeholder="email:API token · PAT · Linear API key" /></label>
                  </div>
                  <label className="rs-field"><span>{t("Create issues automatically")}</span>
                    <select className="rs-select" name="autoCreate" defaultValue={tracker?.autoCreateSeverity ?? ""}>
                      <option value="">{t("No, only on request")}</option>
                      <option value="CRITICAL">{t("For new critical findings")}</option>
                      <option value="HIGH">{t("For new critical and high findings")}</option>
                    </select>
                  </label>
                  <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Verifying…")}>{tracker ? t("Update") : t("Connect")}</SubmitButton></div>
                </ActionForm>
              )}
              {manage && tracker && (
                <ActionForm action={removeTrackerAction.bind(null, slug)} className="rs-row"><SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">{t("Disconnect")}</SubmitButton></ActionForm>
              )}
            </div>
            <div className="rs-card pad" style={{ background: "var(--panel2)" }}>
              <strong className="rs-small" style={{ fontWeight: 600 }}>GitHub App (github.com)</strong>
              <p className="rs-small rs-muted" style={{ margin: "4px 0 10px" }}>
                Read-only access to the repositories you choose: metadata, contents (releases and assets), Actions and checks. Required for private
                repositories and for automatic capture on every release via webhooks.
              </p>
              {appReady ? (
                manage ? (
                  <a className="rs-btn primary" href={`/api/integrations/github/install?org=${slug}`}>{t("Install GitHub App")}</a>
                ) : (
                  <span className="rs-small rs-muted">{t("Ask an admin to install it.")}</span>
                )
              ) : (
                <span className="rs-chip">{t("Not configured on this deployment")}</span>
              )}
            </div>
          </div>
        </section>
      </div>
      <section className="rs-card pad">
        <h2 className="rs-h2">{t("Security policy")}</h2>
        <div className="rs-row" style={{ justifyContent: "space-between" }}>
          <span className="rs-small">
            {ctx.org.requireMfa ? t("Two-factor authentication is required for members of this organization.") : t("Two-factor authentication is optional for members of this organization.")}
          </span>
          {manage && (
            <ActionForm action={requireMfaAction.bind(null, slug, !ctx.org.requireMfa)} className="rs-row">
              <SubmitButton className="rs-btn sm" pendingLabel="…">{ctx.org.requireMfa ? t("Make optional") : t("Require 2FA")}</SubmitButton>
            </ActionForm>
          )}
        </div>
      </section>
      <section className="rs-card pad">
        <h2 className="rs-h2">{t("Data handling")}</h2>
        <ul className="rs-small rs-muted" style={{ margin: 0, paddingLeft: 18 }}>
          <li>{t("GitHub App tokens are minted per request and never stored. Tokens for GitLab, Bitbucket, Azure DevOps, Gitea and GitHub Enterprise are verified, encrypted at rest (AES-256-GCM) and never sent back to the browser.")}</li>
          <li>{t("Original SBOM documents are stored verbatim; attached files are fingerprinted (SHA-256) and not stored.")}</li>
          <li>{t("Vulnerability data comes from OSV.dev; the source is recorded on every finding.")}</li>
          <li>AI features: {env().AI_PROVIDER === "none" ? "disabled on this deployment" : `enabled (${env().AI_PROVIDER}); every draft is marked and requires human approval`}.</li>
        </ul>
      </section>
    </div>
  );
}
