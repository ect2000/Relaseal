import { ActionForm, SubmitButton, type ActionState } from "./forms";
import { When } from "./bits";

type Approval = { id: string; decision: string; subjectDigest: string; actorUserId: string; actorRole: string; comment: string; createdAt: Date };

/** Approve / reject an exact version (digest) and show the decision history. */
export function ApprovalPanel({
  title = "Approval",
  digest,
  approvals,
  members,
  canApprove,
  action,
}: {
  title?: string;
  digest: string;
  approvals: Approval[];
  members: Map<string, string>;
  canApprove: boolean;
  action: (s: ActionState, d: FormData) => Promise<ActionState>;
}) {
  const latest = approvals[0];
  const current = latest && latest.subjectDigest === digest;
  const chip =
    latest && current ? (
      <span className={`rs-chip ${latest.decision === "approved" ? "ok" : "bad"}`}>{latest.decision}</span>
    ) : latest ? (
      <span className="rs-chip warn">Earlier version {latest.decision}</span>
    ) : (
      <span className="rs-chip">Awaiting review</span>
    );
  return (
    <div className="rs-stack" style={{ gap: 10 }}>
      <div className="rs-row" style={{ justifyContent: "space-between" }}>
        <strong className="rs-small" style={{ fontWeight: 600 }}>{title}</strong>
        {chip}
      </div>
      <div className="rs-digest"><span>version</span><code title={digest}>{digest}</code></div>
      {approvals.length > 0 && (
        <ol className="rs-timeline">
          {approvals.map((a) => (
            <li key={a.id}>
              <strong>{a.decision}</strong> by {members.get(a.actorUserId) ?? "former member"} ({a.actorRole.toLowerCase()}) · <When date={a.createdAt} time />
              {a.subjectDigest !== digest && <span className="rs-muted"> · earlier version</span>}
              {a.comment && <div>{a.comment}</div>}
            </li>
          ))}
        </ol>
      )}
      {canApprove ? (
        <ActionForm action={action}>
          <input type="hidden" name="digest" value={digest} />
          <label className="rs-field"><span>Comment (optional)</span><input className="rs-input" name="comment" maxLength={4000} /></label>
          <div className="rs-row">
            <SubmitButton className="rs-btn danger" name="decision" value="rejected" pendingLabel="…">Reject</SubmitButton>
            <SubmitButton name="decision" value="approved" pendingLabel="Approving…">Approve this version</SubmitButton>
          </div>
        </ActionForm>
      ) : (
        <p className="rs-small rs-muted" style={{ margin: 0 }}>Approvals are given by Security, Admin or Owner roles.</p>
      )}
    </div>
  );
}
