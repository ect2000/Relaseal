import Link from "next/link";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { getPolicy, listReports } from "@/server/services/disclosure";
import { hasContact, securityTxt } from "@/server/compliance/cvd";
import { siteUrl } from "@/lib/site";
import { ActionForm, CopyButton, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { disclosurePolicyAction, reportStatusAction } from "../cra-actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Vulnerability disclosure" };

const STATUS: Record<string, string> = { new: "info", acknowledged: "", triaged: "", case_opened: "ok", rejected: "" };

export default async function Disclosure({ params }: { params: Promise<{ org: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  const triage = can(ctx.role, "framework.manage");
  const { policy, reports } = await withOrg(ctx.org.id, async (tx) => ({ policy: await getPolicy(tx), reports: await listReports(tx) }));
  const pub = `${siteUrl()}/trust/${slug}`;
  const txt = securityTxt(policy, { policy: `${pub}/security`, intake: policy.intakeEnabled ? `${pub}/security#report` : null, advisories: `${pub}/advisories`, canonical: policy.websiteUrl ? `${policy.websiteUrl.replace(/\/$/, "")}/.well-known/security.txt` : null });
  const fresh = reports.filter((r) => r.report.status === "new").length;
  return (
    <div className="rs-stack">
      <div className="rs-head">
        <div>
          <h1 className="rs-h1">{t("Vulnerability disclosure")}</h1>
          <p className="rs-sub">
            Coordinated vulnerability disclosure policy, single point of contact and public reporting channel (CRA Art 13(17), Annex I Part II). Advisories:{" "}
            <Link className="rs-link" href={`/app/${slug}/advisories`}>security advisories (CSAF)</Link>.
          </p>
        </div>
        {policy.published && <a className="rs-btn" href={`${pub}/security`} target="_blank" rel="noreferrer">{t("Public page ↗")}</a>}
      </div>

      <section className="rs-card" aria-labelledby="inbox">
        <header><h2 id="inbox">Reports received{fresh ? ` · ${fresh} new` : ""}</h2></header>
        {reports.length === 0 ? (
          <div className="rs-empty">{policy.published && policy.intakeEnabled ? "No reports yet. Researchers can report through your public page." : "Publish the policy with the reporting form enabled to receive reports here."}</div>
        ) : (
          <table className="rs-table stack">
            <thead><tr><th>{t("Report")}</th><th>{t("Product")}</th><th>{t("Received")}</th><th>{t("Status")}</th><th /></tr></thead>
            <tbody>
              {reports.map(({ report: r, product }) => (
                <tr key={r.id}>
                  <td data-label={t("Report")}>
                    <strong>{r.title}</strong>
                    <div className="rs-small rs-muted">{r.reporterName ? `${r.reporterName} · ` : ""}{r.reporterEmail}{r.disclosureConsent ? " · wants credit" : ""}</div>
                    <details><summary className="rs-small rs-link" style={{ cursor: "pointer" }}>{t("Details")}</summary><p className="rs-small" style={{ whiteSpace: "pre-wrap" }}>{r.description}</p></details>
                  </td>
                  <td data-label={t("Product")} className="rs-small">{product ?? (r.productText || "—")}</td>
                  <td data-label={t("Received")}><When date={r.receivedAt} time /></td>
                  <td data-label={t("Status")}>
                    {r.incidentId ? <Link className="rs-link rs-small" href={`/app/${slug}/incidents/${r.incidentId}`}>case opened</Link> : <span className={`rs-chip ${STATUS[r.status] ?? ""}`}>{r.status}</span>}
                  </td>
                  <td data-label="">
                    {triage && !r.incidentId && r.status !== "rejected" && (
                      <ActionForm action={reportStatusAction.bind(null, slug, r.id)} className="rs-row">
                        {r.status === "new" && <SubmitButton className="rs-btn sm" name="intent" value="acknowledged" pendingLabel="…">{t("Acknowledge")}</SubmitButton>}
                        <SubmitButton className="rs-btn sm" name="intent" value="case" pendingLabel="…">{t("Open case")}</SubmitButton>
                        <SubmitButton className="rs-btn sm ghost" name="intent" value="case_aev" pendingLabel="…">{t("Exploited → Art 14 case")}</SubmitButton>
                        <SubmitButton className="rs-btn sm ghost" name="intent" value="rejected" pendingLabel="…">{t("Reject")}</SubmitButton>
                      </ActionForm>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="pol">
          <header><h2 id="pol">{t("Policy")}</h2><span className="rs-small rs-muted">{policy.published ? "published" : "not published"}</span></header>
          <div className="rs-body">
            <ActionForm action={disclosurePolicyAction.bind(null, slug)}>
              <label className="rs-field"><span>{t("Security contact email (single point of contact)")}</span><input className="rs-input" type="email" name="contactEmail" defaultValue={policy.contactEmail ?? ""} disabled={!manage} placeholder="security@yourcompany.com" /></label>
              <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="intakeEnabled" defaultChecked={policy.intakeEnabled} disabled={!manage} /> {t("Accept reports through the Relaseal form on the public page")}</label>
              <label className="rs-field"><span>{t("Other contact URL (optional, https)")}</span><input className="rs-input" name="contactUrl" defaultValue={policy.contactUrl ?? ""} disabled={!manage} /></label>
              <label className="rs-field"><span>{t("Public key URL for encrypted reports (optional, https)")}</span><input className="rs-input" name="encryptionUrl" defaultValue={policy.encryptionUrl ?? ""} disabled={!manage} /></label>
              <label className="rs-field"><span>{t("Your website (for security.txt Canonical / advisory namespace)")}</span><input className="rs-input" name="websiteUrl" defaultValue={policy.websiteUrl ?? ""} disabled={!manage} placeholder="https://www.yourcompany.com" /></label>
              <div className="rs-grid cols-3">
                <label className="rs-field"><span>{t("Acknowledge within (days)")}</span><input className="rs-input" type="number" min={1} max={30} name="acknowledgeDays" defaultValue={policy.acknowledgeDays} disabled={!manage} /></label>
                <label className="rs-field"><span>{t("Initial assessment (days)")}</span><input className="rs-input" type="number" min={1} max={90} name="triageDays" defaultValue={policy.triageDays} disabled={!manage} /></label>
                <label className="rs-field"><span>{t("Disclose at most after (days)")}</span><input className="rs-input" type="number" min={7} max={365} name="disclosureDays" defaultValue={policy.disclosureDays} disabled={!manage} /></label>
              </div>
              <label className="rs-field"><span>{t("Preferred languages")}</span><input className="rs-input" name="languages" defaultValue={policy.languages} disabled={!manage} /></label>
              <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="safeHarbor" defaultChecked={policy.safeHarbor} disabled={!manage} /> {t("Include a safe-harbour commitment for good-faith research")}</label>
              <label className="rs-field"><span>{t("Additional text — Spanish (optional)")}</span><textarea className="rs-textarea" name="extraTextEs" defaultValue={policy.extraTextEs} disabled={!manage} /></label>
              <label className="rs-field"><span>{t("Additional text — English (optional)")}</span><textarea className="rs-textarea" name="extraTextEn" defaultValue={policy.extraTextEn} disabled={!manage} /></label>
              <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="published" defaultChecked={policy.published} disabled={!manage} /> {t("Publish the policy page")}</label>
              {manage && <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Saving…")}>{t("Save")}</SubmitButton></div>}
            </ActionForm>
          </div>
        </section>
        <section className="rs-card" aria-labelledby="txt">
          <header><h2 id="txt">security.txt</h2></header>
          <div className="rs-body rs-stack" style={{ gap: 8 }}>
            <p className="rs-small rs-muted" style={{ margin: 0 }}>
              {t("Serve this at")} <span className="rs-mono">https://your-domain/.well-known/security.txt</span> (RFC 9116), or redirect that path to{" "}
              <span className="rs-mono rs-break">{pub}/security.txt</span>. It expires in one year; Relaseal&apos;s copy always carries a fresh date.
            </p>
            {!hasContact(policy) && <p className="rs-alert warn" style={{ margin: 0 }}>{t("Add at least one contact channel.")}</p>}
            <pre className="rs-input rs-mono rs-small" style={{ whiteSpace: "pre-wrap", height: "auto", padding: 10 }}>{txt}</pre>
            <div className="rs-row"><CopyButton value={txt} label={t("Copy security.txt")} /></div>
          </div>
        </section>
      </div>
    </div>
  );
}
