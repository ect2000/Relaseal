import { ActionForm, SubmitButton } from "./forms";
import { createIssueAction } from "@/app/app/[org]/tracker-actions";

const LABEL = { jira: "Jira", linear: "Linear" } as const;
const CAT: Record<string, string> = { done: "ok", in_progress: "info", todo: "" };

/** Linked Jira/Linear issue for a finding, risk or incident, or a button to create one. */
export function IssueControl({
  slug,
  entityType,
  entityId,
  provider,
  link,
  canCreate,
}: {
  slug: string;
  entityType: "vulnerability_occurrence" | "risk" | "incident";
  entityId: string;
  provider: "jira" | "linear" | null;
  link?: { issueKey: string; url: string; status: string | null; statusCategory: string | null } | null;
  canCreate: boolean;
}) {
  if (link)
    return (
      <span className="rs-row rs-small" style={{ gap: 6 }}>
        <a className="rs-link rs-mono" href={link.url} target="_blank" rel="noreferrer noopener">{link.issueKey}</a>
        {link.status && <span className={`rs-chip ${CAT[link.statusCategory ?? ""] ?? ""}`}>{link.status}</span>}
      </span>
    );
  if (!provider || !canCreate) return null;
  return (
    <ActionForm action={createIssueAction.bind(null, slug, entityType, entityId)} className="rs-row">
      <SubmitButton className="rs-btn sm ghost" pendingLabel="Creating…">Create {LABEL[provider]} issue</SubmitButton>
    </ActionForm>
  );
}
