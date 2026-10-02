import Link from "next/link";

/** Previous / next pagination that keeps the other query parameters. */
export function Pager({ base, params, page, pageSize, total }: { base: string; params: Record<string, string | undefined>; page: number; pageSize: number; total: number }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (pages <= 1) return null;
  const href = (p: number) => {
    const q = new URLSearchParams(Object.entries({ ...params, page: p > 1 ? String(p) : undefined }).filter((e): e is [string, string] => Boolean(e[1])));
    const s = q.toString();
    return s ? `${base}?${s}` : base;
  };
  return (
    <nav className="rs-pager" aria-label="Pagination">
      <span>
        {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, total)} of {total}
      </span>
      {page > 1 ? <Link className="rs-btn sm" href={href(page - 1)}>Previous</Link> : <span className="rs-btn sm" aria-disabled="true">Previous</span>}
      {page < pages ? <Link className="rs-btn sm" href={href(page + 1)}>Next</Link> : <span className="rs-btn sm" aria-disabled="true">Next</span>}
    </nav>
  );
}

export const pageOf = (raw: string | undefined) => Math.max(1, Math.min(10_000, Math.floor(Number(raw) || 1)));
