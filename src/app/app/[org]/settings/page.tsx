import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { providerConnections } from "@/server/db/schema";
import { listMembers, listOrgInvitations } from "@/server/services/orgs";
import { can, ROLES } from "@/server/domain/roles";
import { env, githubAppConfigured } from "@/server/env";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { changeRoleAction, inviteMemberAction, requireMfaAction, revokeInvitationAction } from "../actions";

export const metadata = { title: "Settings" };

const ROLE_HELP: Record<string, string> = {
  OWNER: "Everything, including owners",
  ADMIN: "Members, integrations, all product work, approvals",
  SECURITY: "Product work, VEX assertions, risk reviews, approvals",
  ENGINEER: "Products, releases, SBOMs, triage",
  VIEWER: "Read-only",
};

export default async function Settings({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ github?: string }> }) {
  const { org: slug } = await params;
  const { github } = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const [members, connections, invites] = await Promise.all([
    listMembers(ctx.org.id),
    withOrg(ctx.org.id, (tx) => tx.select().from(providerConnections)),
    manage ? listOrgInvitations(ctx.org.id) : Promise.resolve([]),
  ]);
  const appReady = githubAppConfigured();
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">Settings</h1>
          <p className="rs-sub">{ctx.org.name} · <span className="rs-mono">{slug}</span> · <a className="rs-link" href={`/app/${slug}/settings/developers`}>API &amp; webhooks</a> · <a className="rs-link" href={`/app/${slug}/frameworks`}>Frameworks</a></p>
        </div>
      </div>
      {github === "connected" && <p className="rs-alert ok">GitHub App installation connected.</p>}

      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="members">
          <header><h2 id="members">Members</h2></header>
          <table className="rs-table stack">
            <thead><tr><th>Name</th><th>Role</th><th>Since</th></tr></thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.userId}>
                  <td data-label="Name">{m.name} {m.mfa ? <span className="rs-chip ok">2FA</span> : <span className="rs-chip">no 2FA</span>}<div className="rs-small rs-muted">{m.email}</div></td>
                  <td data-label="Role">
                    {manage && m.userId !== ctx.user.id ? (
                      <ActionForm action={changeRoleAction.bind(null, slug, m.userId)} className="rs-row">
                        <select className="rs-select" name="role" defaultValue={m.role} aria-label={`Role for ${m.name}`} style={{ width: 130, height: 28, padding: "0 8px" }}>
                          {ROLES.map((r) => <option key={r} value={r}>{r.toLowerCase()}</option>)}
                        </select>
                        <SubmitButton className="rs-btn sm" pendingLabel="…">Save</SubmitButton>
                      </ActionForm>
                    ) : (
                      <span className="rs-chip">{m.role.toLowerCase()}</span>
                    )}
                  </td>
                  <td data-label="Since"><When date={m.since} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          {manage && (
            <div className="rs-body" style={{ borderTop: "1px solid var(--line)" }}>
              {invites.length > 0 && (
                <div className="rs-stack" style={{ gap: 6, marginBottom: 14 }}>
                  <span className="rs-small rs-muted">Pending invitations</span>
                  {invites.map((i) => (
                    <ActionForm key={i.id} action={revokeInvitationAction.bind(null, slug, i.id)} className="rs-row">
                      <span className="rs-small" style={{ flex: 1 }}>{i.emailNormalized} <span className="rs-chip">{i.role.toLowerCase()}</span></span>
                      <SubmitButton className="rs-btn sm ghost" pendingLabel="…">Revoke</SubmitButton>
                    </ActionForm>
                  ))}
                </div>
              )}
              <ActionForm action={inviteMemberAction.bind(null, slug)} resetOnSuccess>
                <label className="rs-field">
                  <span>Invite by email</span>
                  <input className="rs-input" name="email" type="email" required placeholder="colleague@company.com" />
                  <small>They accept the invitation after signing in (or signing up) with this email.</small>
                </label>
                <label className="rs-field">
                  <span>Role</span>
                  <select className="rs-select" name="role" defaultValue="ENGINEER">
                    {ROLES.filter((r) => r !== "OWNER" || ctx.role === "OWNER").map((r) => <option key={r} value={r}>{r.toLowerCase()} — {ROLE_HELP[r]}</option>)}
                  </select>
                </label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Inviting…">Invite</SubmitButton></div>
              </ActionForm>
            </div>
          )}
        </section>

        <section className="rs-card" aria-labelledby="integrations">
          <header><h2 id="integrations">Integrations</h2></header>
          <div className="rs-body rs-stack">
            {connections.length === 0 && <p className="rs-small rs-muted" style={{ margin: 0 }}>No integrations yet.</p>}
            {connections.map((c) => (
              <div key={c.id} className="rs-row" style={{ justifyContent: "space-between" }}>
                <span>{c.displayName}</span>
                <span className={`rs-chip ${c.status === "active" ? "ok" : "warn"}`}>{c.status}</span>
              </div>
            ))}
            <div className="rs-card pad" style={{ background: "var(--panel2)" }}>
              <strong className="rs-small" style={{ fontWeight: 600 }}>GitHub App</strong>
              <p className="rs-small rs-muted" style={{ margin: "4px 0 10px" }}>
                Read-only access to the repositories you choose: metadata, contents (releases and assets), Actions and checks. Required for private
                repositories and for automatic capture on every release via webhooks.
              </p>
              {appReady ? (
                manage ? (
                  <a className="rs-btn primary" href={`/api/integrations/github/install?org=${slug}`}>Install GitHub App</a>
                ) : (
                  <span className="rs-small rs-muted">Ask an admin to install it.</span>
                )
              ) : (
                <span className="rs-chip">Not configured on this deployment</span>
              )}
            </div>
            <div className="rs-card pad" style={{ background: "var(--panel2)" }}>
              <strong className="rs-small" style={{ fontWeight: 600 }}>Planned providers</strong>
              <p className="rs-small rs-muted" style={{ margin: "4px 0 0" }}>
                GitLab, Bitbucket, Azure DevOps, Jenkins, Jira, Snyk and Dependency-Track are on the roadmap. The provider layer is built for them;
                they are not available yet.
              </p>
            </div>
          </div>
        </section>
      </div>
      <section className="rs-card pad">
        <h2 className="rs-h2">Security policy</h2>
        <div className="rs-row" style={{ justifyContent: "space-between" }}>
          <span className="rs-small">
            Two-factor authentication is <strong>{ctx.org.requireMfa ? "required" : "optional"}</strong> for members of this organization.
          </span>
          {manage && (
            <ActionForm action={requireMfaAction.bind(null, slug, !ctx.org.requireMfa)} className="rs-row">
              <SubmitButton className="rs-btn sm" pendingLabel="…">{ctx.org.requireMfa ? "Make optional" : "Require 2FA"}</SubmitButton>
            </ActionForm>
          )}
        </div>
      </section>
      <section className="rs-card pad">
        <h2 className="rs-h2">Data handling</h2>
        <ul className="rs-small rs-muted" style={{ margin: 0, paddingLeft: 18 }}>
          <li>Provider tokens are minted per request on the server and never stored or sent to the browser.</li>
          <li>Original SBOM documents are stored verbatim; attached files are fingerprinted (SHA-256) and not stored.</li>
          <li>Vulnerability data comes from OSV.dev; the source is recorded on every finding.</li>
          <li>AI features: {env().AI_PROVIDER === "none" ? "disabled on this deployment" : `enabled (${env().AI_PROVIDER}); every draft is marked and requires human approval`}.</li>
        </ul>
      </section>
    </div>
  );
}
