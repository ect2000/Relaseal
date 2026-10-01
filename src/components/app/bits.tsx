import { CheckCircle2, CircleDashed, AlertTriangle } from "lucide-react";
import type { ItemState } from "@/server/domain/completeness";
import { STATUS_LABEL } from "@/server/domain/vex";
import type { OccurrenceStatus } from "@/server/db/schema";

export function Ring({ percent, label }: { percent: number; label?: string }) {
  return (
    <div
      className="rs-ring"
      style={{ ["--p" as string]: percent }}
      data-label={label ?? `${percent}%`}
      role="img"
      aria-label={`Evidence completeness ${percent} percent`}
    />
  );
}

export function StateIcon({ state }: { state: ItemState }) {
  if (state === "complete") return <CheckCircle2 size={16} className="st-complete" aria-label="Complete" />;
  if (state === "attention") return <AlertTriangle size={16} className="st-attention" aria-label="Needs attention" />;
  return <CircleDashed size={16} className="st-missing" aria-label="Missing" />;
}

export function Severity({ value }: { value: string }) {
  return <span className={`rs-chip sev-${value}`}>{value.toLowerCase()}</span>;
}

const STATUS_TONE: Record<OccurrenceStatus, string> = {
  OPEN: "bad",
  UNDER_REVIEW: "warn",
  AFFECTED: "bad",
  NOT_AFFECTED: "ok",
  FIXED: "ok",
  ACCEPTED_RISK: "warn",
};
export function FindingStatus({ value }: { value: OccurrenceStatus }) {
  return <span className={`rs-chip ${STATUS_TONE[value]}`}>{STATUS_LABEL[value]}</span>;
}

export function ApprovalChip({ approval, digest }: { approval: { decision: string; passportDigest: string } | null | undefined; digest: string }) {
  if (!approval || approval.decision !== "approved") return <span className="rs-chip">Not approved</span>;
  if (approval.passportDigest !== digest) return <span className="rs-chip warn">Approval stale</span>;
  return <span className="rs-chip ok">Approved</span>;
}

const fmt = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", year: "numeric" });
const fmtTime = new Intl.DateTimeFormat("en-GB", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" });

export function When({ date, time = false }: { date: Date | null | undefined; time?: boolean }) {
  if (!date) return <span className="rs-muted">—</span>;
  return (
    <time dateTime={date.toISOString()} title={date.toISOString()}>
      {time ? `${fmtTime.format(date)} UTC` : fmt.format(date)}
    </time>
  );
}

export function Sha({ value, href }: { value: string | null | undefined; href?: string | null }) {
  if (!value) return <span className="rs-muted">—</span>;
  const short = value.replace(/^sha256:/, "").slice(0, 12);
  return href ? (
    <a className="rs-mono rs-link" href={href} target="_blank" rel="noreferrer noopener" title={value}>
      {short}
    </a>
  ) : (
    <span className="rs-mono" title={value}>
      {short}
    </span>
  );
}

export function Bar({ percent }: { percent: number }) {
  return (
    <span className="rs-bar" role="img" aria-label={`${percent}%`}>
      <i style={{ width: `${percent}%` }} />
    </span>
  );
}

export function bytes(n: number | null | undefined) {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB"];
  let v = n / 1024,
    i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

export function ExternalLink({ href, children }: { href: string | null | undefined; children: React.ReactNode }) {
  if (!href || !/^https?:\/\//.test(href)) return <>{children}</>;
  return (
    <a className="rs-link" href={href} target="_blank" rel="noreferrer noopener">
      {children}
    </a>
  );
}
