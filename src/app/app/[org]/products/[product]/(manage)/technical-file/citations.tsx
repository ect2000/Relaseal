import Link from "next/link";
import type { Citation } from "@/server/services/techfile";

/** Source chips for a generated paragraph; each links to the record it came from. */
export function Citations({ items, base }: { items: Citation[]; base: string }) {
  const href = (c: Citation) =>
    c.type === "release"
      ? `${base}/releases/${c.id}`
      : c.type === "risk"
        ? `${base}/risks?risk=${c.id}`
        : c.type === "requirement"
          ? `${base}/compliance?req=${c.id}`
          : c.type === "product" || c.type === "support_policy"
            ? `${base}/profile`
            : null;
  return (
    <span className="rs-row" style={{ gap: 4, marginTop: 4 }}>
      {items.slice(0, 6).map((c, i) => {
        const h = href(c);
        return h ? (
          <Link key={i} href={h} className="rs-chip info" title={c.label}>{c.label.slice(0, 40)}</Link>
        ) : (
          <span key={i} className="rs-chip" title={c.label}>{c.label.slice(0, 40)}</span>
        );
      })}
      {items.length > 6 && <span className="rs-chip">+{items.length - 6}</span>}
    </span>
  );
}
