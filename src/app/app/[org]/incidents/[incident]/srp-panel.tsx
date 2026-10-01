import { CopyButton, ActionForm, SubmitButton, type ActionState } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import type { SrpField } from "@/server/compliance/srp";

interface Submission {
  id: string;
  submittedAt: Date;
  externalReference: string | null;
  reportDigest: string | null;
  pecInvoked: boolean;
  submittedBy: string;
}

/** ENISA SRP copy sheet for one report stage, plus the record of what was submitted. */
export function SrpPanel({
  sheet,
  missing,
  nonEnglish,
  submissions,
  members,
  due,
  srpId,
  usersStage,
  allowPec,
  canManage,
  hasDraft,
  action,
}: {
  sheet: SrpField[];
  missing: string[];
  nonEnglish: string[];
  submissions: Submission[];
  members: Map<string, string>;
  due: Date | null;
  srpId: string | null;
  usersStage: boolean;
  allowPec: boolean;
  canManage: boolean;
  hasDraft: boolean;
  action: (s: ActionState, d: FormData) => Promise<ActionState>;
}) {
  const all = sheet.filter((f) => f.value).map((f) => `${f.label}:\n${f.value}`).join("\n\n");
  return (
    <div className="rs-body rs-stack" style={{ borderTop: "1px solid var(--line)", gap: 12 }}>
      {submissions.length > 0 && (
        <ul className="rs-stack" style={{ listStyle: "none", padding: 0, margin: 0, gap: 6 }}>
          {submissions.map((s) => {
            const late = due && s.submittedAt > due;
            return (
              <li key={s.id} className="rs-row rs-small" style={{ gap: 8 }}>
                <span className={`rs-chip ${late ? "warn" : "ok"}`}>{late ? "submitted late" : "submitted on time"}</span>
                <When date={s.submittedAt} time />
                {s.externalReference && <span className="rs-mono">SRP {s.externalReference}</span>}
                {s.pecInvoked && <span className="rs-chip info">PEC invoked</span>}
                <span className="rs-muted">by {members.get(s.submittedBy) ?? "former member"}</span>
                {s.reportDigest && <span className="rs-mono rs-muted rs-break" title="Digest of the submitted draft revision">{s.reportDigest.slice(0, 19)}…</span>}
              </li>
            );
          })}
        </ul>
      )}

      {!usersStage && sheet.length > 0 && (
        <details open={submissions.length === 0}>
          <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>ENISA SRP form — copy field by field</summary>
          <div className="rs-stack" style={{ gap: 8, marginTop: 10 }}>
            {!hasDraft && <p className="rs-alert info" style={{ margin: 0 }}>Values below come from the prefill. Save the draft so the submission record points at the exact text you sent.</p>}
            {missing.length > 0 && <p className="rs-alert warn" style={{ margin: 0 }}>The SRP will reject the form until these are filled: {missing.join(", ")}.</p>}
            {nonEnglish.length > 0 && (
              <p className="rs-alert warn" style={{ margin: 0 }}>The SRP accepts English only. These fields look like they are in another language: {nonEnglish.join(", ")}.</p>
            )}
            <dl className="rs-stack" style={{ gap: 8, margin: 0 }}>
              {sheet.map((f) => (
                <div key={f.label} className="rs-stack" style={{ gap: 2 }}>
                  <dt className="rs-small rs-muted">
                    {f.label}
                    {f.required ? " *" : ""} <span style={{ opacity: 0.7 }}>· {f.source}</span>
                  </dt>
                  <dd className="rs-row" style={{ margin: 0, flexWrap: "nowrap", alignItems: "flex-start" }}>
                    <span className="rs-small rs-break" style={{ flex: 1, minWidth: 0, whiteSpace: "pre-wrap" }}>{f.value || <span className="rs-muted">—</span>}</span>
                    {f.value && <CopyButton value={f.value} />}
                  </dd>
                </div>
              ))}
            </dl>
            <div className="rs-row"><CopyButton value={all} label="Copy all fields" /></div>
          </div>
        </details>
      )}

      {canManage && (
        <details>
          <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>{usersStage ? "Record that impacted users were informed" : "Record the submission in the SRP"}</summary>
          <ActionForm action={action} resetOnSuccess>
            {!usersStage && (
              <label className="rs-field">
                <span>SRP Notification ID{srpId ? "" : " (shown by the SRP after submitting the early warning)"}</span>
                <input className="rs-input rs-mono" name="reference" defaultValue={srpId ?? ""} maxLength={100} required={!srpId} />
              </label>
            )}
            <label className="rs-field">
              <span>Submitted at (your local time; empty = now)</span>
              <input className="rs-input" type="datetime-local" name="submittedAt" />
            </label>
            {allowPec && (
              <label className="rs-field">
                <span>Particular Exceptional Circumstances invoked? Reasons (leave empty if not)</span>
                <textarea className="rs-textarea" name="pecReasons" maxLength={4000} style={{ minHeight: 48 }} />
              </label>
            )}
            <label className="rs-field">
              <span>Note (optional)</span>
              <input className="rs-input" name="note" maxLength={4000} placeholder={usersStage ? "Channel used: advisory, email, in-product notice…" : "Anything the CSIRT asked or confirmed"} />
            </label>
            <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Recording…">Record</SubmitButton></div>
          </ActionForm>
        </details>
      )}
    </div>
  );
}
