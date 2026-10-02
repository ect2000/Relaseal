"use client";
import Link from "next/link";
import { useActionState, useState } from "react";
import { useFormStatus } from "react-dom";
import type { ActionState } from "@/components/app/forms";
import { useT } from "@/components/i18n";

export interface Row {
  id: string;
  fullName: string;
  htmlUrl: string | null;
  isPrivate: boolean;
  status: string;
  connection: string;
  firstSeen: string;
  productHref: string | null;
  productName: string | null;
}

const STATUS_CHIP: Record<string, [string, string]> = {
  pending: ["info", "new"],
  imported: ["ok", "imported"],
  ignored: ["", "ignored"],
  gone: ["warn", "no longer visible"],
};

function Btn({ children, className = "rs-btn sm", name, value, disabled }: { children: React.ReactNode; className?: string; name?: string; value?: string; disabled?: boolean }) {
  const { pending } = useFormStatus();
  return (
    <button type="submit" className={className} name={name} value={value} disabled={pending || disabled} aria-disabled={pending || disabled}>
      {pending ? "…" : children}
    </button>
  );
}

/** Selectable list of discovered repositories with one-click import. */
export function ImportTable({
  rows,
  products,
  action,
  canManage,
  status,
  connectionId,
  q,
}: {
  rows: Row[];
  products: { id: string; name: string }[];
  action: (s: ActionState, d: FormData) => Promise<ActionState>;
  canManage: boolean;
  status: string;
  connectionId: string;
  q: string;
}) {
  const t = useT();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [state, submit] = useActionState(async (prev: ActionState, data: FormData) => {
    const r = await action(prev, data);
    if (r?.ok) setSelected(new Set());
    return r;
  }, null);
  const selectable = rows.filter((r) => r.status !== "imported");
  const allSelected = selectable.length > 0 && selectable.every((r) => selected.has(r.id));
  const pendingCount = rows.filter((r) => r.status === "pending").length;
  const toggle = (id: string) =>
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id);
      else n.add(id);
      return n;
    });

  return (
    <form action={submit} className="rs-stack" style={{ gap: 12 }}>
      <input type="hidden" name="connection" value={connectionId} />
      <input type="hidden" name="q" value={q} />
      {canManage && rows.length > 0 && (
        <div className="rs-card pad rs-stack" style={{ gap: 10 }}>
          <div className="rs-row" style={{ justifyContent: "space-between" }}>
            <label className="rs-row rs-small" style={{ gap: 6 }}>
              <input
                type="checkbox"
                checked={allSelected}
                onChange={() => setSelected(allSelected ? new Set() : new Set(selectable.map((r) => r.id)))}
                aria-label={t("Select all repositories")}
              />
              {selected.size ? `${selected.size} selected` : "Select all"}
            </label>
            {status !== "ignored" && pendingCount > 0 && (
              <Btn className="rs-btn primary" name="intent" value="import_all">
                Import all {pendingCount} new
              </Btn>
            )}
          </div>
          <div className="rs-row" style={{ flexWrap: "wrap" }}>
            <label className="rs-row rs-small" style={{ gap: 6, flex: "1 1 260px", minWidth: 0 }}>
              <span style={{ whiteSpace: "nowrap" }}>{t("Import as")}</span>
              <select className="rs-select" name="productId" defaultValue="" style={{ minWidth: 0 }}>
                <option value="">a new product per repository</option>
                {products.map((p) => <option key={p.id} value={p.id}>part of {p.name}</option>)}
              </select>
            </label>
            <Btn name="intent" value="import" disabled={!selected.size}>{t("Import selected")}</Btn>
            {status === "ignored" ? (
              <Btn className="rs-btn sm ghost" name="intent" value="restore" disabled={!selected.size}>{t("Restore")}</Btn>
            ) : (
              <Btn className="rs-btn sm ghost" name="intent" value="ignore" disabled={!selected.size}>{t("Ignore")}</Btn>
            )}
          </div>
        </div>
      )}
      <div aria-live="polite">{state?.message && <p className={`rs-alert ${state.ok ? "ok" : "error"}`} style={{ margin: 0 }}>{state.message}</p>}</div>
      <div className="rs-card rs-table-wrap">
        <table className="rs-table stack">
          <thead>
            <tr>
              {canManage && <th style={{ width: 28 }}><span className="sr-only">{t("Select")}</span></th>}
              <th>{t("Repository")}</th>
              <th>{t("Status")}</th>
              {canManage && <th />}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const [cls, label] = STATUS_CHIP[r.status] ?? ["", r.status];
              return (
                <tr key={r.id}>
                  {canManage && (
                    <td data-label="">
                      {r.status !== "imported" && (
                        <input type="checkbox" name="ids" value={r.id} checked={selected.has(r.id)} onChange={() => toggle(r.id)} aria-label={`Select ${r.fullName}`} />
                      )}
                    </td>
                  )}
                  <td data-label={t("Repository")} style={{ minWidth: 0, width: "100%" }}>
                    <span className="rs-mono rs-break">{r.htmlUrl ? <a className="rs-link" href={r.htmlUrl} target="_blank" rel="noreferrer noopener">{r.fullName}</a> : r.fullName}</span>
                    <div className="rs-small rs-muted">
                      {r.isPrivate ? "private · " : ""}
                      {r.connection} · found {r.firstSeen}
                    </div>
                  </td>
                  <td data-label={t("Status")}>
                    {r.status === "imported" && r.productHref ? (
                      <Link className="rs-link rs-small" href={r.productHref}>{r.productName}</Link>
                    ) : (
                      <span className={`rs-chip ${cls}`}>{label}</span>
                    )}
                  </td>
                  {canManage && (
                    <td data-label="">
                      {(r.status === "pending" || r.status === "gone") && (
                        <Btn name="only" value={r.id}>{t("Import")}</Btn>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
            {!rows.length && (
              <tr><td colSpan={4} className="rs-muted">Nothing here{q ? " for this filter" : ""}.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </form>
  );
}
