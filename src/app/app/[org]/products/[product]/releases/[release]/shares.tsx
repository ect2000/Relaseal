import { withOrg } from "@/server/db/client";
import { listShares } from "@/server/services/shares";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { SecretForm } from "../../../../settings/developers/secret-form";
import { createShareAction, revokeShareAction } from "../../../../actions";
import { getT } from "@/server/i18n";

/** Customer share links for this release (or "always the latest release"). */
export async function Shares({ orgId, slug, productId, releaseId, canShare }: { orgId: string; slug: string; productId: string; releaseId: string; canShare: boolean }) {
  const t = await getT();
  const links = (await withOrg(orgId, (tx) => listShares(tx, productId))).filter((l) => !l.releaseId || l.releaseId === releaseId);
  const now = new Date();
  return (
    <section className="rs-card" aria-labelledby="share">
      <header><h2 id="share">{t("Share with customers")}</h2><span className="rs-small rs-muted">read-only link: passport, SBOM, VEX, advisories, approved EU declaration</span></header>
      {links.length > 0 && (
        <table className="rs-table stack">
          <tbody>
            {links.map((l) => {
              const dead = l.revokedAt || (l.expiresAt && l.expiresAt < now);
              return (
                <tr key={l.id}>
                  <td data-label={t("Recipient")}>{l.label}<div className="rs-small rs-muted">{l.releaseId ? "this release" : "always the latest release"}</div></td>
                  <td data-label={t("Views")} className="rs-small">{l.views} view(s){l.lastViewedAt && <> · last <When date={l.lastViewedAt} /></>}</td>
                  <td data-label={t("Status")} className="rs-small">
                    {l.revokedAt ? <span className="rs-chip">revoked</span> : dead ? <span className="rs-chip">expired</span> : <span className="rs-chip ok">active{l.expiresAt ? ` until ${l.expiresAt.toISOString().slice(0, 10)}` : ""}</span>}
                  </td>
                  <td data-label="">
                    {canShare && !dead && (
                      <ActionForm action={revokeShareAction.bind(null, slug, l.id)} className="rs-row"><SubmitButton className="rs-btn sm ghost danger" pendingLabel="…">{t("Revoke")}</SubmitButton></ActionForm>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {canShare ? (
        <div className="rs-body" style={{ borderTop: links.length ? "1px solid var(--line)" : undefined }}>
          <SecretForm action={createShareAction.bind(null, slug, productId, releaseId)} submit={t("Create link")}>
            <div className="rs-grid cols-2">
              <label className="rs-field"><span>{t("Recipient")}</span><input className="rs-input" name="label" required maxLength={120} placeholder={t("Customer name or tender reference")} /></label>
              <label className="rs-field"><span>{t("Valid for (days, empty = no expiry)")}</span><input className="rs-input" name="days" type="number" min={1} max={730} defaultValue={90} /></label>
            </div>
            <div className="rs-row" style={{ justifyContent: "flex-start", flexWrap: "wrap" }}>
              <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="latest" /> {t("Always show the latest release")}</label>
              <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="sbom" defaultChecked /> SBOM</label>
              <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="vex" defaultChecked /> VEX</label>
              <label className="rs-row rs-small" style={{ gap: 4 }}><input type="checkbox" name="declaration" defaultChecked /> {t("EU declaration (if approved)")}</label>
            </div>
          </SecretForm>
          <p className="rs-small rs-muted" style={{ margin: "8px 0 0" }}>{t("The link is shown once. Anyone with it can view these documents until it expires or is revoked; views are counted.")}</p>
        </div>
      ) : (
        <div className="rs-empty">{t("Owners, admins and security reviewers can share evidence with customers.")}</div>
      )}
    </section>
  );
}
