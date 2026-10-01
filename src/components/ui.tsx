"use client";
import Link from "next/link";
import { useEffect, useId, useRef, useState } from "react";
import { ArrowUpRight, ArrowRight, Layers3, Menu, X } from "lucide-react";
import { analytics, type AnalyticsEvent } from "@/lib/analytics";
import { sources } from "@/lib/cra";
export function Brand() {
  return (
    <Link className="brand" href="/" aria-label="Relaseal home">
      <Layers3 size={25} strokeWidth={1.7} />
      <span>
        Relaseal<span className="brand-dot">.</span>
      </span>
    </Link>
  );
}
export function CTA({
  href = "/pilot",
  children = "Join the pilot",
  secondary = false,
  event,
}: {
  href?: string;
  children?: React.ReactNode;
  secondary?: boolean;
  event?: AnalyticsEvent;
}) {
  return (
    <Link
      href={href}
      className={`button ${secondary ? "secondary" : ""}`}
      onClick={() => event && analytics.track(event)}
    >
      {children}
      <ArrowRight size={16} />
    </Link>
  );
}
export function OfficialLink({
  href,
  children,
}: {
  href: string;
  children: React.ReactNode;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="source-link"
      onClick={() =>
        analytics.track("official_source_clicked", { destination: href })
      }
    >
      {children}
      <ArrowUpRight size={13} />
    </a>
  );
}
export function Header() {
  const [open, setOpen] = useState(false);
  return (
    <header className="site-header">
      <div className="nav-inner">
        <Brand />
        <nav
          aria-label="Main navigation"
          className={open ? "nav-links open" : "nav-links"}
        >
          <Link onClick={() => setOpen(false)} href="/#product">
            Product
          </Link>
          <Link onClick={() => setOpen(false)} href="/#passport">
            Release Passport
          </Link>
          <Link onClick={() => setOpen(false)} href="/#cra">
            CRA
          </Link>
          <Link href="/demo">Demo</Link>
          <Link onClick={() => setOpen(false)} href="/#faq">
            FAQ
          </Link>
        </nav>
        <div className="nav-actions">
          <Link href="/login" className="text-link">
            Sign in
          </Link>
          <CTA />
          <button
            className="icon-button mobile-menu"
            aria-label={open ? "Close menu" : "Open menu"}
            aria-expanded={open}
            onClick={() => setOpen(!open)}
          >
            {open ? <X /> : <Menu />}
          </button>
        </div>
      </div>
    </header>
  );
}
export function Footer() {
  return (
    <footer>
      <div className="container footer-top">
        <div>
          <Brand />
          <p>Evidence for every release.</p>
          <span className="tiny">Built around the way you ship.</span>
        </div>
        <div>
          <span className="eyebrow">Product</span>
          <Link href="/#passport">Release Passport</Link>
          <Link href="/demo">Interactive demo</Link>
          <Link href="/pilot">Founding pilot</Link>
        </div>
        <div>
          <span className="eyebrow">Resources</span>
          <Link href="/cra">EU CRA guide</Link>
          <OfficialLink href={sources.commission}>
            European Commission
          </OfficialLink>
          <OfficialLink href={sources.enisa}>ENISA</OfficialLink>
        </div>
        <div>
          <span className="eyebrow">Legal</span>
          <Link href="/privacy">Privacy</Link>
          <Link href="/imprint">Imprint</Link>
        </div>
      </div>
      <div className="container footer-bottom">
        <p>
          Relaseal is an independent product and is not affiliated with or
          endorsed by the European Union, European Commission or ENISA.
        </p>
        <p>Technical information only. Not legal advice.</p>
        <span>© {new Date().getFullYear()} Relaseal</span>
      </div>
    </footer>
  );
}
export function Modal({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (open) d?.showModal();
    else d?.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onCancel={onClose}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
    >
      <div className="modal-head">
        <div>
          <span className="eyebrow">Demo workflow</span>
          <h2 id={titleId}>{title}</h2>
        </div>
        <button
          autoFocus
          className="icon-button"
          onClick={onClose}
          aria-label="Close dialog"
        >
          <X />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export function Attribution() {
  useEffect(() => {
    try {
      const p = new URLSearchParams(location.search);
      const data: Record<string, string> = JSON.parse(
        sessionStorage.getItem("relaseal-attribution") || "{}",
      );
      for (const k of [
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_content",
      ]) {
        const v = p.get(k);
        if (v) data[k] = v.slice(0, 200);
      }
      if (document.referrer) {
        try {
          const referrerOrigin = new URL(document.referrer).origin;
          if (referrerOrigin !== location.origin && !data.referrer)
            data.referrer = referrerOrigin;
        } catch {}
      }
      if (Object.keys(data).length)
        sessionStorage.setItem("relaseal-attribution", JSON.stringify(data));
    } catch {}
  }, []);
  return null;
}
