import Link from "next/link";
import { notFound } from "next/navigation";
import { desc, eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { products, releases } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { loadIncident, prefill } from "@/server/services/incidents";
import { listMembers } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import { SRP_PORTAL } from "@/server/compliance/reporting";
import { STATUS_LABEL } from "@/server/domain/vex";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { FindingStatus, Severity, When } from "@/components/app/bits";
import { ApprovalPanel } from "@/components/app/approval-panel";
import { Deadline } from "../deadline";
import { decideAction, incidentEventAction, incidentReleaseAction, incidentStatusAction, reportAction, submissionAction } from "../../compliance-actions";
import { looksNonEnglish, missingRequired, srpSheet } from "@/server/compliance/srp";
import { SrpPanel } from "./srp-panel";
import { IssueControl } from "@/components/app/issue-control";
import { getTracker, issueLinksFor } from "@/server/services/trackers";
import { getT } from "@/server/i18n";

export const metadata = { title: "Incident case" };

const EVENT_KINDS: Record<string, string> = {
  note: "Note",
  assessment: "Assessment",
  mitigation: "Mitigation",
  communication: "Communication",
  corrective_measure_available: "Corrective / mitigating measure available",
  submitted_early_warning: "Early warning submitted (SRP)",
  submitted_notification: "Notification submitted (SRP)",
  submitted_final_report: "Final report submitted (SRP)",
  submitted_intermediate: "Intermediate report submitted (SRP)",
  users_informed: "Impacted users informed",
};

export default async function IncidentPage({ params }: { params: Promise<{ org: string; incident: string }> }) {
  const t = await getT();
  const { org: slug, incident: id } = await params;
  const ctx = await requireOrg(slug);
  if (!/^[0-9a-f-]{36}$/i.test(id)) notFound();
  const data = await withOrg(ctx.org.id, async (tx) => {
    try {
      const view = await loadIncident(tx, id);
      const rels = await tx
        .select({ id: releases.id, version: releases.version, product: products.name })
        .from(releases)
        .innerJoin(products, eq(products.id, releases.productId))
        .orderBy(desc(releases.discoveredAt))
        .limit(200);
      return { view, rels };
    } catch (e) {
      if (e instanceof ServiceError && e.code === "not_found") return null;
      throw e;
    }
  });
  if (!data) notFound();
  const { view, rels } = data;
  const i = view.incident;
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const manage = can(ctx.role, "framework.manage");
  const submitted = new Set([...view.events.filter((e) => e.kind.startsWith("submitted_")).map((e) => e.kind.replace("submitted_", "")), ...view.submissions.map((s) => s.stage)]);
  const reportable = i.kind !== "vulnerability_case";
  const linkedIds = new Set(view.affected.map((a) => a.releaseId));
  const { tracker, issueLink } = await withOrg(ctx.org.id, async (tx) => ({ tracker: await getTracker(tx), issueLink: (await issueLinksFor(tx, "incident", [i.id])).get(i.id) }));

  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/incidents`}>{t("Incidents")}</Link><span aria-hidden>/</span><span aria-current="page">{i.reference}</span></nav>
      <section className="rs-passport-head">
        <div>
          <span className="rs-eyebrow">{i.reference} · {i.kind.replace(/_/g, " ")}</span>
          <h1>{i.title}</h1>
          <div className="rs-row rs-small" style={{ gap: 14 }}>
            <span className="rs-chip warn">{i.status}</span>
            <span className="rs-muted">aware <When date={i.awareAt} time /></span>
            {i.vulnerabilityId && <span className="rs-mono">{i.vulnerabilityId}</span>}
            <span className="rs-muted">owner {i.ownerUserId ? members.get(i.ownerUserId) ?? "former member" : "unassigned"}</span>
          </div>
          {i.summary && <p className="rs-small" style={{ marginTop: 10, color: "inherit" }}>{i.summary}</p>}
        </div>
        <div className="rs-stack" style={{ gap: 8, justifyItems: "end" }}>
          <a className="rs-btn sm" href={`/app/${slug}/incidents/${i.id}/export`}>{t("Export package (JSON)")}</a>
          <IssueControl slug={slug} entityType="incident" entityId={i.id} provider={tracker?.provider ?? null} link={issueLink} canCreate={manage} />
          <a className="rs-btn sm" href={SRP_PORTAL} target="_blank" rel="noreferrer noopener">{t("Open ENISA SRP ↗")}</a>
          {i.srpNotificationId && <span className="rs-small rs-mono">SRP {i.srpNotificationId}</span>}
          {manage && (
            <ActionForm action={incidentStatusAction.bind(null, slug, i.id)} className="rs-row">
              <select className="rs-select" name="status" defaultValue={i.status} aria-label={t("Case status")} style={{ width: 140, height: 28, padding: "0 8px" }}>
                {["open", "reporting", "monitoring", "closed"].map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <SubmitButton className="rs-btn sm" pendingLabel="…">Set</SubmitButton>
            </ActionForm>
          )}
        </div>
      </section>

      {view.deadlines.length > 0 && (
        <section className="rs-card" aria-labelledby="dl">
          <header><h2 id="dl">{t("Article 14 deadlines")}</h2><span className="rs-small rs-muted">{t("Computed from awareness and recorded events")}</span></header>
          <div className="rs-body rs-grid cols-3">
            {view.deadlines.map((d) => (
              <div key={d.stage} className="rs-stack" style={{ gap: 4 }}>
                {d.due ? <Deadline title={d.title} due={d.due.toISOString()} done={submitted.has(d.stage)} /> : <span className="rs-chip">{d.title}: not started</span>}
                <span className="rs-small rs-muted">{d.reference} · {d.basis}</span>
              </div>
            ))}
          </div>
          <p className="rs-small rs-muted" style={{ padding: "0 16px 14px", margin: 0 }}>
            The SRP has no API: copy the fields of each stage into the portal (EU Login, English only), then record the submission below. Reports go to the CSIRT of
            your main establishment (Spain: INCIBE-CERT) and to ENISA.
            {!view.manufacturer.declared && " Set the manufacturer name in the product profile; the organization name is used meanwhile."}
          </p>
        </section>
      )}

      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="aff">
          <header><h2 id="aff">Affected releases ({view.affected.length})</h2></header>
          <table className="rs-table">
            <tbody>
              {view.affected.map((a) => (
                <tr key={a.releaseId}><td>{a.productName}</td><td><Link className="rs-link rs-mono" href={`/app/${slug}/products/${a.productSlug}/releases/${a.releaseId}?tab=vulnerabilities`}>{a.version}</Link></td></tr>
              ))}
              {view.affected.length === 0 && <tr><td className="rs-muted">{t("None linked.")}</td></tr>}
            </tbody>
          </table>
          {manage && rels.some((r) => !linkedIds.has(r.id)) && (
            <div className="rs-body" style={{ borderTop: "1px solid var(--line)" }}>
              <ActionForm action={incidentReleaseAction.bind(null, slug, i.id)} className="rs-row">
                <select className="rs-select" name="releaseId" aria-label={t("Release to link")} style={{ flex: 1, minWidth: 0 }}>
                  {rels.filter((r) => !linkedIds.has(r.id)).map((r) => <option key={r.id} value={r.id}>{r.product} {r.version}</option>)}
                </select>
                <SubmitButton className="rs-btn sm" pendingLabel="…">Link</SubmitButton>
              </ActionForm>
            </div>
          )}
        </section>
        <section className="rs-card" aria-labelledby="ctx">
          <header><h2 id="ctx">{t("Technical context from the evidence graph")}</h2></header>
          {view.findings.length === 0 ? (
            <div className="rs-empty">{t("No matching findings in affected releases.")}</div>
          ) : (
            <table className="rs-table">
              <tbody>
                {view.findings.map((f) => (
                  <tr key={f.occurrenceId}>
                    <td><Severity value={f.severity} /></td>
                    <td className="rs-mono">{f.component}@{f.version}</td>
                    <td><FindingStatus value={f.status} />{f.decision && <div className="rs-small rs-muted">{f.decision.impactStatement ?? f.decision.actionStatement}</div>}</td>
                    <td className="rs-small rs-muted">{f.fixedVersions.length ? `fixed in ${f.fixedVersions.join(", ")}` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      </div>

      {view.stages.map((st) => {
        const saved = view.latestByStage.get(st.stage);
        const values = (saved?.content as Record<string, string> | undefined) ?? prefill(view, st.stage);
        return (
          <section key={st.stage} className="rs-card" aria-labelledby={`st-${st.stage}`}>
            <header>
              <h2 id={`st-${st.stage}`}>{st.title} <span className="rs-mono rs-muted" style={{ fontWeight: 400 }}>{st.reference}</span></h2>
              <span className="rs-small rs-muted">{st.deadline}{saved ? ` · draft rev ${saved.revision}` : " · prefilled from evidence"}</span>
            </header>
            <div className="rs-body rs-grid side">
              <ActionForm action={reportAction.bind(null, slug, i.id, st.stage, st.fields.map((f) => f.key))}>
                {st.fields.map((f) => (
                  <label key={f.key} className="rs-field">
                    <span>{f.label}{f.required ? "" : " (optional)"}</span>
                    <textarea className="rs-textarea" name={`f_${f.key}`} defaultValue={values[f.key] ?? ""} disabled={!manage} style={{ minHeight: 64 }} />
                  </label>
                ))}
                {manage && <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Saving…")}>{t("Save draft revision")}</SubmitButton></div>}
              </ActionForm>
              <div>
                {saved ? (
                  <ApprovalPanel
                    title={t("Draft approval")}
                    digest={saved.digest}
                    approvals={view.approvals.get(saved.id) ?? []}
                    members={members}
                    canApprove={can(ctx.role, "framework.approve")}
                    action={decideAction.bind(null, slug, "incident_report", saved.id)}
                  />
                ) : (
                  <p className="rs-small rs-muted">{t("Save a draft to request approval. Drafts are prefilled from the case and the evidence graph and must be reviewed by a person.")}</p>
                )}
              </div>
            </div>
            {reportable && (() => {
              const sheet =
                st.stage === "user_notice"
                  ? []
                  : srpSheet({
                      kind: i.kind as "actively_exploited_vulnerability" | "severe_incident",
                      stage: st.stage,
                      incident: { reference: i.reference, title: i.title, awareAt: i.awareAt, correctiveMeasureAt: i.correctiveMeasureAt, vulnerabilityId: i.vulnerabilityId },
                      manufacturer: view.manufacturer,
                      products: view.affected.map((a) => ({ name: a.productName, version: a.version })),
                      content: values,
                      draft: saved ? { revision: saved.revision, digest: saved.digest } : null,
                    });
              return (
                <SrpPanel
                  sheet={sheet}
                  missing={missingRequired(sheet)}
                  nonEnglish={sheet.filter((f) => f.source !== "Relaseal" && looksNonEnglish(f.value)).map((f) => f.label)}
                  submissions={view.submissions.filter((x) => x.stage === st.stage)}
                  members={members}
                  due={view.deadlines.find((d) => d.stage === st.stage)?.due ?? null}
                  srpId={i.srpNotificationId}
                  usersStage={st.stage === "user_notice"}
                  allowPec={st.stage === "notification" && i.kind === "actively_exploited_vulnerability"}
                  canManage={manage}
                  hasDraft={Boolean(saved)}
                  action={submissionAction.bind(null, slug, i.id, st.stage)}
                />
              );
            })()}
          </section>
        );
      })}

      <section className="rs-card" aria-labelledby="tl">
        <header><h2 id="tl">{t("Timeline")}</h2></header>
        <div className="rs-body rs-grid side">
          <ol className="rs-timeline">
            {view.events.map((e) => (
              <li key={e.id}>
                <strong>{EVENT_KINDS[e.kind] ?? e.kind}</strong> · <When date={e.occurredAt} time />
                {e.actorUserId && <span className="rs-muted"> · {members.get(e.actorUserId) ?? "former member"}</span>}
                {e.body && <div style={{ whiteSpace: "pre-wrap" }}>{e.body}</div>}
              </li>
            ))}
          </ol>
          {manage && (
            <ActionForm action={incidentEventAction.bind(null, slug, i.id)} resetOnSuccess>
              <label className="rs-field"><span>{t("Event")}</span>
                <select className="rs-select" name="kind" defaultValue="note">{Object.entries(EVENT_KINDS).filter(([k]) => !k.startsWith("submitted_") && k !== "users_informed").map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
              </label>
              <label className="rs-field"><span>{t("When (local time, optional)")}</span><input className="rs-input" type="datetime-local" name="occurredAt" /></label>
              <label className="rs-field"><span>{t("Details")}</span><textarea className="rs-textarea" name="body" placeholder={t("E.g. SRP reference number, what was communicated…")} /></label>
              <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Adding…")}>{t("Add to timeline")}</SubmitButton></div>
            </ActionForm>
          )}
        </div>
      </section>
      <p className="rs-small rs-muted">Finding statuses use Relaseal workflow labels ({Object.values(STATUS_LABEL).join(", ")}).</p>
    </div>
  );
}
