"use client";
import { useEffect, useState } from "react";
import Link from "next/link";
import {
  LayoutDashboard,
  Box,
  GitBranch,
  FileCode2,
  ScanLine,
  Layers3,
  Radio,
  BookOpen,
  Settings,
  ArrowUpRight,
  ArrowRight,
  ChevronLeft,
  Menu,
  X,
  Terminal,
  ChevronDown,
} from "lucide-react";
import { Brand, CTA, OfficialLink } from "./ui";
import { Passport, SBOM, Vulnerability, Evidence, DataTable } from "./passport";
import { Incident } from "./incident";
import {
  products,
  releases,
  organization,
  passport,
  evidence,
} from "@/lib/demo-data";
import { milestones, sources } from "@/lib/cra";
import { analytics } from "@/lib/analytics";
const screens = [
  "Overview",
  "Products",
  "Releases",
  "SBOM",
  "Vulnerabilities",
  "Evidence",
  "Incidents",
  "CRA",
  "Settings",
];
const icons = [
  LayoutDashboard,
  Box,
  GitBranch,
  FileCode2,
  ScanLine,
  Layers3,
  Radio,
  BookOpen,
  Settings,
];
export function DemoApp() {
  const [screen, setScreen] = useState("Overview");
  const [release, setRelease] = useState<string | null>(null);
  const [menu, setMenu] = useState(false);
  const [product, setProduct] = useState<string | null>(null);
  useEffect(() => {
    analytics.track("demo_opened");
    const read = () => {
      const p = new URLSearchParams(location.search);
      const s = p.get("view");
      setScreen(s && screens.includes(s) ? s : "Overview");
      const r = p.get("release");
      setRelease(releases.some((x) => x.version === r) ? r : null);
    };
    read();
    window.addEventListener("popstate", read);
    return () => window.removeEventListener("popstate", read);
  }, []);
  function navigate(s: string) {
    setScreen(s);
    setRelease(null);
    setProduct(null);
    setMenu(false);
    history.pushState({}, "", `/demo?view=${encodeURIComponent(s)}`);
  }
  function openRelease(v: string) {
    setScreen("Releases");
    setRelease(v);
    setProduct(null);
    history.pushState({}, "", `/demo?view=Releases&release=${v}`);
    analytics.track("demo_release_opened", { version: v });
  }
  const releaseTable = (
    <DataTable
      headers={[
        "Version",
        "Product",
        "Date",
        "Commit",
        "SBOM",
        "Security",
        "Evidence",
      ]}
      rows={releases.map((r) => [
        <button
          className="release-link"
          key={r.version}
          onClick={() => openRelease(r.version)}
        >
          <GitBranch size={14} />
          {r.version}
          <ArrowUpRight size={12} />
        </button>,
        r.product,
        r.date,
        <code key="c">{r.commit}</code>,
        <span className="status" key="s">
          Generated
        </span>,
        "Reviewed",
        `${r.completeness}%`,
      ])}
    />
  );
  return (
    <div className="demo-shell">
      <aside className={`demo-sidebar ${menu ? "is-open" : ""}`}>
        <div className="sidebar-brand">
          <Brand />
          <button
            className="icon-button mobile-menu"
            aria-label="Close workspace menu"
            onClick={() => setMenu(false)}
          >
            <X />
          </button>
        </div>
        <div className="workspace-switch">
          <div className="workspace-icon">N</div>
          <div>
            Northstar Devices<small>Demo workspace</small>
          </div>
          <ChevronDown size={14} />
        </div>
        <span className="sidebar-label">WORKSPACE</span>
        <nav aria-label="Demo navigation">
          {screens.map((s, i) => {
            const I = icons[i];
            return (
              <button
                key={s}
                aria-label={s}
                className={screen === s ? "active" : ""}
                aria-current={screen === s ? "page" : undefined}
                onClick={() => navigate(s)}
              >
                <I size={17} />
                {s}
                {s === "Vulnerabilities" && (
                  <span className="nav-count">2</span>
                )}
              </button>
            );
          })}
        </nav>
        <div className="sidebar-bottom">
          <div className="demo-notice">
            <span className="blue-dot" /> A look at what’s next
            <p>Explore with fictional data. No integrations are connected.</p>
            <Link href="/pilot">
              Join the founding pilot <ArrowUpRight size={13} />
            </Link>
          </div>
          <Link className="back-site" href="/">
            <ChevronLeft size={14} /> Back to Relaseal
          </Link>
        </div>
      </aside>
      {menu && (
        <button
          aria-label="Close menu backdrop"
          className="sidebar-backdrop"
          onClick={() => setMenu(false)}
        />
      )}
      <div className="demo-main">
        <header className="demo-header">
          <button
            className="icon-button mobile-menu"
            aria-label="Open workspace menu"
            onClick={() => setMenu(true)}
          >
            <Menu />
          </button>
          <span>
            {organization}
            <span className="crumb">/</span>
            <strong>{release ? "Release Passport" : screen}</strong>
          </span>
          <div>
            <span className="badge">DEMO WORKSPACE</span>
            <span className="avatar">ND</span>
          </div>
        </header>
        <main id="main" className="demo-content">
          <div className="demo-page-heading">
            <div>
              <span className="eyebrow">
                {release ? "RELEASE RECORD" : "NORTHSTAR DEVICES / WORKSPACE"}
              </span>
              <h1>{release ? "Release Passport" : screen}</h1>
              <p>
                {release
                  ? "A traceable record of the version you shipped."
                  : "Your software releases, with the evidence to back them up."}
              </p>
            </div>
            <span className="tiny demo-date">
              21 September 2026 <span className="badge">Demo data</span>
            </span>
          </div>
          {release ? (
            <>
              <button
                className="text-button back-button"
                onClick={() => navigate("Releases")}
              >
                <ChevronLeft size={15} /> All releases
              </button>
              <Passport key={release} version={release} />
            </>
          ) : screen === "Overview" ? (
            <>
              <div className="stats">
                {[
                  ["3", "Products"],
                  ["14", "Releases"],
                  ["184", "Components"],
                  ["2", "Open reviews"],
                  ["27", "Evidence records"],
                  ["1", "Demo incident"],
                ].map(([n, l]) => (
                  <div key={l}>
                    <span>{l}</span>
                    <strong>{n}</strong>
                  </div>
                ))}
              </div>
              <div className="overview-evidence">
                <div>
                  <span className="eyebrow">
                    LATEST RELEASE / NORTHSTAR AGENT
                  </span>
                  <h2>Evidence, attached.</h2>
                  <p>
                    <span className="mono">v3.8.12</span>{" "}
                    <span className="muted">· 21 Sep 2026 · f83ac21</span>
                  </p>
                  <button
                    className="button secondary"
                    onClick={() => openRelease(passport.version)}
                  >
                    Open Release Passport <ArrowRight size={15} />
                  </button>
                </div>
                <div className="evidence-meter">
                  <div className="ring">
                    <span>
                      92<small>%</small>
                    </span>
                  </div>
                  <div>
                    <strong>Evidence completeness</strong>
                    <p>
                      27 linked records
                      <br />2 items awaiting evidence
                    </p>
                    <span className="tiny">
                      Illustrative coverage, not compliance.
                    </span>
                  </div>
                </div>
              </div>
              <section className="demo-section">
                <div className="section-bar">
                  <h2>Recent releases</h2>
                  <button
                    className="text-button"
                    onClick={() => navigate("Releases")}
                  >
                    View releases <ArrowRight size={14} />
                  </button>
                </div>
                {releaseTable}
                <p className="tiny">
                  Showing 3 representative releases from the fictional
                  workspace.
                </p>
              </section>
              <div className="two-column equal demo-columns">
                <section>
                  <div className="section-bar">
                    <h3>Open vulnerabilities</h3>
                    <span className="badge amber">2 open reviews</span>
                  </div>
                  <button
                    className="list-action"
                    onClick={() => navigate("Vulnerabilities")}
                  >
                    <ScanLine size={18} />
                    <span>
                      CVE-2026-DEMO-001
                      <small>Northstar Agent · Under review</small>
                    </span>
                    <ArrowUpRight size={15} />
                  </button>
                  <button
                    className="list-action"
                    onClick={() => navigate("Vulnerabilities")}
                  >
                    <ScanLine size={18} />
                    <span>
                      Dependency review
                      <small>Northstar Agent · Decision pending</small>
                    </span>
                    <ArrowUpRight size={15} />
                  </button>
                </section>
                <section>
                  <h3>Recent evidence</h3>
                  {evidence.slice(0, 3).map((e) => (
                    <button
                      className="list-action"
                      onClick={() => navigate("Evidence")}
                      key={e[0]}
                    >
                      <FileCode2 size={17} />
                      <span>
                        {e[0]}
                        <small>
                          {e[1]} · {e[2]}
                        </small>
                      </span>
                      <span className="tiny">{e[3]}</span>
                    </button>
                  ))}
                </section>
                <section>
                  <h3>Incident workflow</h3>
                  <p className="muted">1 demo incident · Triage recorded</p>
                  <button
                    className="text-button"
                    onClick={() => navigate("Incidents")}
                  >
                    Prepare the reporting package <ArrowRight size={14} />
                  </button>
                </section>
                <section>
                  <h3>Upcoming tasks</h3>
                  <p className="task">
                    <span className="blue-dot" /> Review dependency impact{" "}
                    <span className="tiny">Pending</span>
                  </p>
                  <p className="task">
                    <span className="blue-dot" /> Attach support policy{" "}
                    <span className="tiny">Pending</span>
                  </p>
                </section>
              </div>
            </>
          ) : screen === "Products" ? (
            <>
              <div className="product-list">
                {products.map((p) => (
                  <button
                    key={p.name}
                    className="product-item"
                    onClick={() => setProduct(p.name)}
                  >
                    <span className="product-icon">
                      <Terminal size={22} />
                    </span>
                    <div>
                      <h3>{p.name}</h3>
                      <p>{p.type}</p>
                    </div>
                    <div>
                      <span className="mono">{p.version}</span>
                      <small>Latest release</small>
                    </div>
                    <div>
                      <strong>{p.evidence}</strong>
                      <small>Evidence completeness</small>
                    </div>
                    <ArrowUpRight size={17} />
                  </button>
                ))}
              </div>
              {product && (
                <section className="demo-section">
                  <div className="section-bar">
                    <h2>{product}</h2>
                    <span className="badge">Demo data</span>
                  </div>
                  <div className="detail-grid">
                    {Object.entries({
                      SBOM: "Generated",
                      "Open reviews": products.find((p) => p.name === product)
                        ?.reviews,
                      "Support period": `${products.find((p) => p.name === product)?.support} (demo)`,
                      "Last activity": "21 Sep 2026",
                    }).map(([k, v]) => (
                      <div key={k}>
                        <span>{k}</span>
                        <strong>{v}</strong>
                      </div>
                    ))}
                  </div>
                  {product === "Northstar Agent" ? (
                    <button
                      className="button"
                      onClick={() => openRelease(passport.version)}
                    >
                      Open latest release <ArrowRight size={15} />
                    </button>
                  ) : (
                    <p className="muted">
                      Detailed sample passport available for Northstar Agent.
                    </p>
                  )}
                </section>
              )}
            </>
          ) : screen === "Releases" ? (
            <section className="demo-section">
              <div className="section-bar">
                <h2>Release history</h2>
                <span className="badge">
                  3 sample records / 14 demo releases
                </span>
              </div>
              {releaseTable}
            </section>
          ) : screen === "SBOM" ? (
            <section className="demo-section">
              <SBOM />
            </section>
          ) : screen === "Vulnerabilities" ? (
            <section className="demo-section">
              <Vulnerability />
              <div className="sub-panel">
                <h3>Dependency review · DEMO-REVIEW-002</h3>
                <p>grpc-java · Northstar Agent v3.8.12</p>
                <p className="muted">
                  Decision pending. Validate dependency context with the
                  engineering owner.
                </p>
              </div>
            </section>
          ) : screen === "Evidence" ? (
            <section className="demo-section">
              <Evidence />
            </section>
          ) : screen === "Incidents" ? (
            <section className="demo-section">
              <div className="section-bar">
                <h2>Incident DEMO-INC-001</h2>
                <span className="badge amber">Triage in progress</span>
              </div>
              <p>
                Northstar Agent · Fictional vulnerability handling scenario.
              </p>
              <Incident />
            </section>
          ) : screen === "CRA" ? (
            <section className="demo-section">
              <h2>CRA readiness context</h2>
              <p className="muted">
                Exact obligations depend on product scope and classification.
              </p>
              <div className="milestones">
                {milestones.map((m) => (
                  <article key={m.date}>
                    <span className="mono">{m.date}</span>
                    <h3>{m.title}</h3>
                    <p>{m.text}</p>
                  </article>
                ))}
              </div>
              <OfficialLink href={sources.law}>
                Regulation (EU) 2024/2847
              </OfficialLink>
              <p>
                Release evidence can support technical documentation
                preparation. This demo does not assess compliance.
              </p>
              <Link className="text-link" href="/cra">
                Read the CRA guide <ArrowRight size={14} />
              </Link>
            </section>
          ) : (
            <section className="demo-section">
              <h2>Workspace settings</h2>
              <div className="detail-grid">
                <div>
                  <span>Organization</span>
                  <strong>{organization}</strong>
                </div>
                <div>
                  <span>Environment</span>
                  <strong>Public demo · Read-only sample data</strong>
                </div>
                <div>
                  <span>Integrations</span>
                  <strong>GitHub, GitLab, CI/CD — planned</strong>
                </div>
                <div>
                  <span>Notifications</span>
                  <strong>No emails or reports are sent</strong>
                </div>
              </div>
              <p className="muted">
                Settings are illustrative. No real account or repository is
                connected.
              </p>
              <CTA>Discuss your workflow</CTA>
            </section>
          )}
          <div className="demo-footnote">
            <span className="blue-dot" /> All organization, product and security
            records shown here are fictional demo data.
          </div>
        </main>
      </div>
    </div>
  );
}
