"use client";
import { useState } from "react";
import {
  ArrowRight,
  GitCommitHorizontal,
  GitBranch,
  Box,
  Fingerprint,
  FileCode2,
  Check,
  CircleDot,
  Download,
  Layers3,
} from "lucide-react";
import {
  passport,
  releases,
  components,
  evidence,
  changes,
  vulnerability,
} from "@/lib/demo-data";
const tabs = [
  "Overview",
  "SBOM",
  "Vulnerabilities",
  "Evidence",
  "Changes",
  "Audit log",
];
export function DataTable({
  headers,
  rows,
}: {
  headers: string[];
  rows: React.ReactNode[][];
}) {
  return (
    <div
      className="table-scroll"
      tabIndex={0}
      role="region"
      aria-label={headers.join(", ")}
    >
      <table>
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => (
                <td key={j}>{c}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function SBOM() {
  return (
    <>
      <div className="section-bar">
        <h3>Component inventory</h3>
        <span className="badge">CycloneDX · 184 components</span>
      </div>
      <p className="tiny">
        4 sample components shown · Demo data. Status is fictional, not a
        security assessment.
      </p>
      <DataTable
        headers={[
          "Component",
          "Version",
          "Source",
          "License",
          "Vulnerability state",
        ]}
        rows={components.map((c) => [
          <span className="mono" key={c.name}>
            {c.name}
          </span>,
          c.version,
          c.source,
          c.license,
          <span className="status" key="s">
            {c.state}
          </span>,
        ])}
      />
    </>
  );
}
export function Vulnerability() {
  return (
    <div className="vulnerability">
      <div className="section-bar">
        <h3 className="mono">{vulnerability.id}</h3>
        <span className="badge amber">Demo vulnerability</span>
      </div>
      <div className="detail-grid">
        {[
          ["Status", vulnerability.status],
          ["Decision", vulnerability.decision],
          ["Affected versions", vulnerability.versions.join(", ")],
          ["Mitigation", vulnerability.mitigation],
        ].map(([k, v]) => (
          <div key={k}>
            <span>{k}</span>
            <strong>{v}</strong>
          </div>
        ))}
      </div>
      <p className="tiny">Associated evidence</p>
      <div className="tags">
        {vulnerability.evidence.map((e) => (
          <span key={e}>{e}</span>
        ))}
      </div>
    </div>
  );
}
export function Evidence({ version = passport.version }: { version?: string }) {
  return (
    <>
      <p className="tiny">
        9 example objects of 27 evidence records · 21 Sep 2026 · UTC · Demo data
      </p>
      <DataTable
        headers={[
          "Evidence object",
          "Source",
          "Timestamp",
          "Release",
          "Identifier",
          "Status",
        ]}
        rows={evidence.map((e) => [
          e[0],
          e[1],
          e[3],
          version,
          <code key="id">{e[2]}</code>,
          <span className="status" key="s">
            {e[4]}
          </span>,
        ])}
      />
    </>
  );
}
export function Changes() {
  return (
    <>
      <div className="section-bar">
        <h3>Release diff</h3>
        <span className="mono">
          v3.8.11 <ArrowRight size={13} className="inline-icon" /> v3.8.12
        </span>
      </div>
      <div className="change-list">
        {changes.map((c, i) => (
          <div key={c}>
            <span className={i === 1 ? "muted" : "accent"}>
              {i === 1 ? "−" : "+"}
            </span>
            <span>{c.replace(/^[+−]\d /, (m) => m.slice(1))}</span>
            <span className="tiny">Recorded</span>
          </div>
        ))}
      </div>
    </>
  );
}
export function Passport({
  compact = false,
  version = passport.version,
}: {
  compact?: boolean;
  version?: string;
}) {
  const [active, setActive] = useState("Overview");
  const r = releases.find((x) => x.version === version) || releases[0];
  return (
    <div className={`passport ${compact ? "compact" : ""}`}>
      <div className="passport-top">
        <span>
          <Layers3 size={16} /> Release Passport
        </span>
        <span className="tiny">
          {compact ? "PREVIEW" : "DEMO DATA"} <span className="blue-dot" />
        </span>
      </div>
      <div className="passport-title">
        <div>
          <div className="tiny">NORTHSTAR DEVICES / AGENT</div>
          <h2>
            {passport.product} <span className="version">{version}</span>
          </h2>
          <p>
            <span className="status">
              <span className="status-dot" /> Released
            </span>
            <span className="tiny">{r.date}</span>
          </p>
        </div>
        <div className="completeness">
          <strong>
            {r.completeness}
            <small>%</small>
          </strong>
          <span>Evidence completeness</span>
          <div className="progress">
            <i style={{ width: `${r.completeness}%` }} />
          </div>
        </div>
      </div>
      {!compact && (
        <div
          className="tabs"
          role="tablist"
          aria-label="Release Passport sections"
        >
          {tabs.map((t, i) => (
            <button
              key={t}
              role="tab"
              id={`tab-${t.replaceAll(" ", "-")}`}
              aria-controls="passport-panel"
              aria-selected={active === t}
              tabIndex={active === t ? 0 : -1}
              onClick={() => setActive(t)}
              onKeyDown={(e) => {
                if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
                  e.preventDefault();
                  const n = tabs[(i + (e.key === "ArrowRight" ? 1 : 5)) % 6];
                  setActive(n);
                  document
                    .getElementById(`tab-${n.replaceAll(" ", "-")}`)
                    ?.focus();
                }
              }}
            >
              {t}
            </button>
          ))}
        </div>
      )}
      <div
        className="passport-body"
        id={!compact ? "passport-panel" : undefined}
        role={!compact ? "tabpanel" : undefined}
        aria-labelledby={
          !compact ? `tab-${active.replaceAll(" ", "-")}` : undefined
        }
      >
        {active === "Overview" ? (
          <>
            <div className="metadata">
              {[
                [GitCommitHorizontal, "Commit", r.commit],
                [GitBranch, "Tag", version],
                [Box, "Build", r.build],
                [Fingerprint, "Artifact", "SHA-256 verified"],
              ].map(([Icon, label, value]) => {
                const I = Icon as typeof Box;
                return (
                  <div key={String(label)}>
                    <span>
                      <I size={14} />
                      {String(label)}
                    </span>
                    <strong className="mono">{String(value)}</strong>
                  </div>
                );
              })}
            </div>
            <div className="passport-checks">
              {[
                ["Software bill of materials", "Generated", "184 components"],
                ["Security tests", "Passed", "CI workflow #4821"],
                ["Known vulnerabilities", "2 reviewed", "Decisions attached"],
                ["Risk review", "Approved", "Engineering review"],
              ].map(([l, s, d]) => (
                <div key={l}>
                  <span className="check-icon">
                    <Check size={13} />
                  </span>
                  <span>
                    {l}
                    <small>{d}</small>
                  </span>
                  <span className="check-status">{s}</span>
                </div>
              ))}
            </div>
            <div className="passport-end">
              <span>
                <FileCode2 size={14} />
                <strong>27</strong> evidence records linked to this release
              </span>
              <span className="mono">rp_demo_4821</span>
            </div>
          </>
        ) : active === "SBOM" ? (
          <SBOM />
        ) : active === "Vulnerabilities" ? (
          <Vulnerability />
        ) : active === "Evidence" ? (
          <Evidence version={version} />
        ) : active === "Changes" ? (
          <Changes />
        ) : (
          <div className="audit-log">
            {evidence.map((e) => (
              <div key={e[0]}>
                <CircleDot size={14} />
                <code>{e[3]} UTC</code>
                <span>
                  {e[0]} · {e[4]}
                </span>
                <span className="tiny">Demo release team</span>
              </div>
            ))}
          </div>
        )}
      </div>
      {!compact && (
        <div className="passport-bottom">
          <span className="tiny">
            Illustrative evidence coverage; not a CRA compliance score.
          </span>
          <button
            className="text-button"
            onClick={() => {
              const blob = new Blob(
                [
                  JSON.stringify(
                    {
                      ...passport,
                      version,
                      git_tag: version,
                      commit_sha: r.commit,
                      build_id: r.build,
                      release_date: r.date,
                      completeness: r.completeness,
                      demo: true,
                      evidence,
                      components,
                    },
                    null,
                    2,
                  ),
                ],
                { type: "application/json" },
              );
              const u = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = u;
              a.download = "relaseal-demo-passport.json";
              a.click();
              URL.revokeObjectURL(u);
            }}
          >
            <Download size={14} /> Export demo JSON
          </button>
        </div>
      )}
    </div>
  );
}
