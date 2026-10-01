import Link from "next/link";
import { LayoutDashboard, Box, ShieldAlert, ScrollText, Settings, Search, BookCheck, Siren, MessageSquareText, GitBranch, Megaphone, FileWarning } from "lucide-react";
import { pendingCounts } from "@/server/services/discovery";
import { orgEntitlements } from "@/server/services/billing";
import { eq, sql } from "drizzle-orm";
import { withOrg } from "@/server/db/client";
import { vulnerabilityReports } from "@/server/db/schema";
import { Brand } from "@/components/ui";
import { NavLinks, MenuToggle } from "@/components/app/nav";
import { requireOrg, userOrganizations } from "@/server/auth/guard";
import { logout } from "../../(auth)/actions";

export default async function OrgLayout({ children, params }: { children: React.ReactNode; params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  const ctx = await requireOrg(slug);
  const [orgs, pending, newReports, plan] = await Promise.all([
    userOrganizations(ctx.user.id),
    pendingCounts(ctx.org.id),
    withOrg(ctx.org.id, async (tx) => (await tx.select({ n: sql<number>`count(*)::int` }).from(vulnerabilityReports).where(eq(vulnerabilityReports.status, "new")))[0]?.n ?? 0),
    orgEntitlements(ctx.org.id),
  ]);
  const newRepos = [...pending.values()].reduce((a, b) => a + b, 0);
  const base = `/app/${slug}`;
  return (
    <div className="rs-shell" data-menu="closed">
      <aside className="rs-side" aria-label="Sidebar">
        <Brand />
        <div className="rs-org">
          <strong title={ctx.org.name}>{ctx.org.name}</strong>
          <span>{ctx.role.toLowerCase()}</span>
          {orgs.length > 1 && (
            <details style={{ marginTop: 6 }}>
              <summary className="rs-small rs-muted" style={{ cursor: "pointer" }}>Switch organization</summary>
              <ul style={{ listStyle: "none", padding: 0, margin: "6px 0 0" }}>
                {orgs.filter((o) => o.slug !== slug).map((o) => (
                  <li key={o.slug}><Link className="rs-link rs-small" href={`/app/${o.slug}`}>{o.name}</Link></li>
                ))}
              </ul>
            </details>
          )}
        </div>
        <NavLinks
          items={[
            { href: base, label: "Overview", icon: <LayoutDashboard size={15} />, exact: true },
            { href: `${base}/products`, label: "Products", icon: <Box size={15} /> },
            { href: `${base}/repositories`, label: "Repositories", icon: <GitBranch size={15} />, badge: newRepos },
            { href: `${base}/vulnerabilities`, label: "Vulnerabilities", icon: <ShieldAlert size={15} /> },
            { href: `${base}/incidents`, label: "Incidents", icon: <Siren size={15} /> },
            { href: `${base}/disclosure`, label: "Disclosure", icon: <FileWarning size={15} />, badge: newReports },
            { href: `${base}/advisories`, label: "Advisories", icon: <Megaphone size={15} /> },
            { href: `${base}/compliance`, label: "Compliance", icon: <BookCheck size={15} /> },
            { href: `${base}/assistant`, label: "Ask Relaseal", icon: <MessageSquareText size={15} /> },
            { href: `${base}/audit`, label: "Audit log", icon: <ScrollText size={15} /> },
            { href: `${base}/settings`, label: "Settings", icon: <Settings size={15} /> },
          ]}
        />
        <div className="rs-side-foot">
          <Link href={`/app/account?org=${slug}`} className="rs-link" title={ctx.user.email}>{ctx.user.name}</Link>
          <Link href="/app?new=1" className="rs-link rs-small">New organization</Link>
          <form action={logout}>
            <button type="submit">Sign out</button>
          </form>
        </div>
      </aside>
      <div className="rs-main">
        <header className="rs-top">
          <MenuToggle />
          <span className="rs-crumbs"><Link href={base}>{ctx.org.name}</Link></span>
          <form className="rs-search" action={`${base}/search`} role="search">
            <label className="rs-row" style={{ gap: 6 }}>
              <Search size={14} className="rs-muted" aria-hidden />
              <span className="sr-only">Search</span>
              <input className="rs-input" name="q" placeholder="Release, component, CVE, commit…" />
            </label>
          </form>
        </header>
        <main id="main" className="rs-content">
          {(plan.state === "trial" && (plan.daysLeft ?? 99) <= 7) || plan.state === "trial_ended" || plan.state === "past_due" ? (
            <p className={`rs-alert ${plan.state === "trial" ? "info" : "warn"}`} style={{ marginBottom: 16 }}>
              {plan.state === "trial" ? `Your trial ends in ${plan.daysLeft} day(s).` : plan.state === "trial_ended" ? "Your trial has ended." : "The last payment failed."}{" "}
              <Link className="rs-link" href={`${base}/settings/billing`}>{plan.state === "past_due" ? "Update payment" : "Choose a plan"}</Link>
            </p>
          ) : null}
          {children}
        </main>
      </div>
    </div>
  );
}
