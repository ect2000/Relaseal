"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Menu, X } from "lucide-react";

export function NavLinks({ items }: { items: { href: string; label: string; icon: React.ReactNode; exact?: boolean; badge?: number }[] }) {
  const path = usePathname();
  return (
    <nav className="rs-nav" aria-label="Workspace">
      {items.map((i) => {
        const active = i.exact ? path === i.href : path === i.href || path.startsWith(`${i.href}/`);
        return (
          <Link key={i.href} href={i.href} aria-current={active ? "page" : undefined}>
            {i.icon}
            {i.label}
            {i.badge ? <span className="rs-chip info" style={{ marginLeft: "auto" }} aria-label={`${i.badge} new`}>{i.badge}</span> : null}
          </Link>
        );
      })}
    </nav>
  );
}

/** Toggles the off-canvas sidebar on small screens via a data attribute on the shell. */
export function MenuToggle() {
  const path = usePathname();
  // The menu is open only for the path it was opened on, so navigating closes it.
  const [openOn, setOpenOn] = useState<string | null>(null);
  const open = openOn === path;
  const setOpen = (v: boolean | ((o: boolean) => boolean)) =>
    setOpenOn((prev) => ((typeof v === "function" ? v(prev === path) : v) ? path : null));
  useEffect(() => {
    const shell = document.querySelector(".rs-shell");
    shell?.setAttribute("data-menu", open ? "open" : "closed");
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setOpenOn(null);
    const onClick = (e: MouseEvent) => {
      if (open && !(e.target as Element).closest(".rs-side, .rs-menu-toggle")) setOpenOn(null);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("click", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("click", onClick);
    };
  }, [open]);
  return (
    <button
      type="button"
      className="rs-btn sm ghost rs-menu-toggle"
      aria-label={open ? "Close navigation" : "Open navigation"}
      aria-expanded={open}
      onClick={() => setOpen((o) => !o)}
    >
      {open ? <X size={16} /> : <Menu size={16} />}
    </button>
  );
}
