import Link from "next/link";
import { RefreshCw, ScanLine, Upload } from "lucide-react";
import type { OrgContext } from "@/server/auth/guard";
import type { PassportView } from "@/server/services/passport";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { auditPage, sbomComponentPage } from "@/server/services/queries";
import { previousReleaseId, releaseDiff } from "@/server/services/exports";
import { providerFor } from "@/server/services/source";
import { SupplyChain } from "./supply-chain";
import { IssueControl } from "@/components/app/issue-control";
import { getTracker, issueLinksFor } from "@/server/services/trackers";
import { Shares } from "./shares";
import { DOCUMENT_KINDS } from "@/server/services/governance";
import { STATUS_LABEL } from "@/server/domain/vex";
import { log } from "@/server/log";
import { ActionForm, DecisionFields, SubmitButton } from "@/components/app/forms";
import { ApprovalChip, ExternalLink, FindingStatus, Severity, Sha, StateIcon, When, bytes } from "@/components/app/bits";
import { EVIDENCE_TYPE_LABEL, JUSTIFICATION_LABEL } from "@/components/app/labels";
import {
  approvalAction,
  attachDocumentAction,
  decisionAction,
  recollectAction,
  rescanAction,
  riskReviewAction,
  uploadSbomAction,
  uploadScanAction,
} from "../../../../actions";

type P = { p: PassportView; ctx: OrgContext };

export function OverviewTab({ p, ctx, base }: P & { base: string }) {
  const write = can(ctx.role, "product.write");
  const slug = ctx.org.slug;
  const sbom = p.sboms.find((s) => s.status === "parsed");
  const okBuilds = p.builds.filter((b) => b.conclusion === "success").length;
  const actions = p.completeness.items.filter((i) => i.state !== "complete");
  return (
    <div className="rs-grid side">
      <div className="rs-stack">
        <section className="rs-card" aria-labelledby="checklist">
          <header>
            <h2 id="checklist">Evidence completeness</h2>
            <span className="rs-small rs-muted">{p.completeness.complete}/{p.completeness.required} · {p.completeness.percent}%</span>
          </header>
          <ul className="rs-checklist">
            {p.completeness.items.map((i) => (
              <li key={i.key}>
                <StateIcon state={i.state} />
                <div>
                  <div className="label">{i.label}</div>
                  <div className="detail">{i.help}</div>
                </div>
                <span className={`rs-small st-${i.state}`} style={{ textAlign: "right" }}>{i.detail}</span>
              </li>
            ))}
          </ul>
          <p className="rs-small rs-muted" style={{ padding: "0 16px 14px", margin: 0 }}>
            Percentage = satisfied requirements ÷ requirements configured for this product, rounded down. It measures evidence availability, not regulatory compliance.
          </p>
        </section>

        <section className="rs-card" aria-labelledby="facts">
          <header><h2 id="facts">Release record</h2></header>
          <div className="rs-body">
            <dl className="rs-kv">
              <dt>Source</dt>
              <dd>
                {p.release.tagName ? <span className="rs-mono">{p.release.tagName}</span> : "—"} →{" "}
                <Sha value={p.release.commitSha} href={p.repository?.htmlUrl && p.release.commitSha ? `${p.repository.htmlUrl}/commit/${p.release.commitSha}` : null} />
              </dd>
              <dt>Build</dt>
              <dd>{p.builds.length ? `${okBuilds} successful of ${p.builds.length} CI run(s)` : "No CI runs linked"}</dd>
              <dt>Artifacts</dt>
              <dd>
                {p.artifacts.length
                  ? p.artifacts.map((a) => (
                      <div key={a.id} className="rs-small">
                        <span>{a.name}</span> <span className="rs-muted">{bytes(a.sizeBytes)}</span>{" "}
                        {a.hashes[0] ? <Sha value={a.hashes[0].value} /> : <span className="rs-chip warn">no digest</span>}
                        {a.hashes[0] && <span className="rs-muted"> ({a.hashes.map((h) => h.source.replace("_", " ")).join(", ")})</span>}
                      </div>
                    ))
                  : "None captured"}
              </dd>
              <dt>SBOM</dt>
              <dd>{sbom ? `${sbom.format === "cyclonedx" ? "CycloneDX" : "SPDX"} ${sbom.specVersion ?? ""} · ${sbom.componentCount} components · ${sbom.sourceRef}` : "Not attached"}</dd>
              <dt>Vulnerabilities</dt>
              <dd>
                {p.latestScan
                  ? `${p.findings.length} finding(s) via ${p.latestScan.provider.toUpperCase()} · ${p.latestScan.status}`
                  : "Not scanned"}{" "}
                {p.latestScan?.completedAt && <span className="rs-muted">(<When date={p.latestScan.completedAt} time />)</span>}
              </dd>
              <dt>Security checks</dt>
              <dd>
                {p.checks.filter((c) => c.category === "security").map((c) => (
                  <span key={c.id} className={`rs-chip ${c.conclusion === "success" ? "ok" : "warn"}`} style={{ marginRight: 4 }}>{c.name}</span>
                ))}
                {!p.checks.some((c) => c.category === "security") && "None detected"}
              </dd>
              <dt>Last collected</dt>
              <dd><When date={p.release.lastCollectedAt} time /></dd>
            </dl>
          </div>
        </section>
      </div>

      <div className="rs-stack">
        {actions.length > 0 && (
          <section className="rs-card" aria-labelledby="todo">
            <header><h2 id="todo">{actions.length} action{actions.length > 1 ? "s" : ""} required</h2></header>
            <ul className="rs-checklist">
              {actions.map((i) => (
                <li key={i.key} style={{ gridTemplateColumns: "20px minmax(0,1fr)" }}>
                  <StateIcon state={i.state} />
                  <div>
                    <div className="label">{i.label}</div>
                    <div className="detail">{i.detail}</div>
                    {i.key === "vulnerability_review" && <Link className="rs-link rs-small" href={`${base}?tab=vulnerabilities`}>Review findings</Link>}
                    {(i.key === "risk_review" || i.key === "approval") && <Link className="rs-link rs-small" href={`${base}?tab=governance`}>Open risk & approval</Link>}
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}
        {write && (
          <section className="rs-card" aria-labelledby="sbom-upload">
            <header><h2 id="sbom-upload">Attach SBOM</h2></header>
            <div className="rs-body">
              <ActionForm action={uploadSbomAction.bind(null, slug, p.release.id)} resetOnSuccess>
                <label className="rs-field">
                  <span>CycloneDX or SPDX JSON (≤ 4 MB)</span>
                  <input className="rs-input" type="file" name="sbom" accept=".json,application/json" required />
                  <small>SBOM assets attached to the GitHub release are imported automatically, up to 50 MB.</small>
                </label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Importing…"><Upload size={13} /> Import SBOM</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        )}
        {write && (
          <section className="rs-card" aria-labelledby="scan-upload">
            <header><h2 id="scan-upload">Import scanner results</h2></header>
            <div className="rs-body">
              <ActionForm action={uploadScanAction.bind(null, slug, p.release.id)} resetOnSuccess>
                <label className="rs-field">
                  <span>Trivy, Grype, Snyk or Dependency-Track JSON (≤ 4 MB)</span>
                  <input className="rs-input" type="file" name="report" accept=".json,application/json" required />
                  <small>Findings are matched to this release&apos;s SBOM components and reviewed like OSV findings. CI templates upload them automatically.</small>
                </label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Importing…"><Upload size={13} /> Import report</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        )}
        <SupplyChain orgId={ctx.org.id} slug={slug} releaseId={p.release.id} write={write} />
        <Shares orgId={ctx.org.id} slug={slug} productId={p.product.id} releaseId={p.release.id} canShare={can(ctx.role, "framework.approve")} />
        {write && (
          <section className="rs-card" aria-labelledby="refresh">
            <header><h2 id="refresh">Refresh</h2></header>
            <div className="rs-body rs-row">
              {p.release.repositoryId && (
                <ActionForm action={recollectAction.bind(null, slug, p.release.id)} className="">
                  <SubmitButton className="rs-btn sm" pendingLabel="Queuing…"><RefreshCw size={12} /> Re-collect evidence</SubmitButton>
                </ActionForm>
              )}
              {sbom && (
                <ActionForm action={rescanAction.bind(null, slug, p.release.id)} className="">
                  <SubmitButton className="rs-btn sm" pendingLabel="Queuing…"><ScanLine size={12} /> Rescan vulnerabilities</SubmitButton>
                </ActionForm>
              )}
            </div>
          </section>
        )}
        {write && (
          <section className="rs-card" aria-labelledby="attach">
            <header><h2 id="attach">Attach evidence</h2></header>
            <div className="rs-body">
              <ActionForm action={attachDocumentAction.bind(null, slug, p.release.id)} resetOnSuccess>
                <label className="rs-field"><span>Title</span><input className="rs-input" name="title" required minLength={3} maxLength={200} /></label>
                <label className="rs-field">
                  <span>Type</span>
                  <select className="rs-select" name="kind" defaultValue="security_test">
                    {Object.entries(DOCUMENT_KINDS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                  </select>
                </label>
                <label className="rs-field"><span>Link (optional)</span><input className="rs-input" name="url" type="url" placeholder="https://" /></label>
                <label className="rs-field">
                  <span>File (optional)</span>
                  <input className="rs-input" type="file" name="file" />
                  <small>Only the SHA-256 fingerprint and file name are stored.</small>
                </label>
                <label className="rs-field"><span>Notes (optional)</span><textarea className="rs-textarea" name="content" maxLength={20000} /></label>
                <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Attaching…">Attach</SubmitButton></div>
              </ActionForm>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}

export async function ComponentsTab({ p, ctx, base, q, page }: P & { base: string; q?: string; page: number }) {
  const sbom = p.sboms.find((s) => s.status === "parsed");
  if (!sbom)
    return <div className="rs-card rs-empty"><strong>No SBOM attached</strong>Import a CycloneDX or SPDX JSON SBOM on the overview tab.</div>;
  const data = await withOrg(ctx.org.id, (tx) => sbomComponentPage(tx, sbom.id, { q, page }));
  const pages = Math.max(1, Math.ceil(data.total / data.pageSize));
  const link = (n: number) => `${base}?tab=components${q ? `&q=${encodeURIComponent(q)}` : ""}&page=${n}`;
  return (
    <div className="rs-grid side">
      <section className="rs-card" aria-labelledby="comps">
        <header>
          <h2 id="comps">Components ({data.total}{q ? ` matching "${q}"` : ""})</h2>
          <form className="rs-row" action={base} role="search">
            <input type="hidden" name="tab" value="components" />
            <label className="sr-only" htmlFor="cq">Filter components</label>
            <input id="cq" className="rs-input" name="q" defaultValue={q} placeholder="name, purl or license" style={{ width: 200, height: 28 }} />
          </form>
        </header>
        <div className="rs-table-wrap">
          <table className="rs-table stack">
            <thead><tr><th>Component</th><th>Version</th><th>Licenses</th><th>Package URL</th></tr></thead>
            <tbody>
              {data.rows.map((c) => (
                <tr key={c.id}>
                  <td data-label="Component">{c.namespace ? <span className="rs-muted">{c.namespace}/</span> : null}{c.name}{c.supplier && <div className="rs-small rs-muted">{c.supplier}</div>}</td>
                  <td data-label="Version" className="rs-mono">{c.version || "—"}</td>
                  <td data-label="Licenses">{c.licenses.length ? c.licenses.join(", ") : <span className="rs-muted">not declared</span>}</td>
                  <td data-label="purl" className="rs-mono rs-break rs-muted">{c.purl ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="rs-pager">
          Page {data.page} of {pages}
          {data.page > 1 && <Link className="rs-btn sm" href={link(data.page - 1)}>Previous</Link>}
          {data.page < pages && <Link className="rs-btn sm" href={link(data.page + 1)}>Next</Link>}
        </div>
      </section>
      <div className="rs-stack">
        <section className="rs-card" aria-labelledby="sbomdoc">
          <header><h2 id="sbomdoc">SBOM documents</h2></header>
          <div className="rs-body rs-stack">
            {p.sboms.map((s) => (
              <div key={s.id} className="rs-small">
                <div className="rs-row" style={{ justifyContent: "space-between" }}>
                  <strong style={{ fontWeight: 600 }}>{s.sourceRef}</strong>
                  <span className={`rs-chip ${s.status === "parsed" ? "ok" : "bad"}`}>{s.status}</span>
                </div>
                <div className="rs-muted">{s.format} {s.specVersion} · {s.componentCount} components · {bytes(s.sizeBytes)} · {s.source.replace("_", " ")}</div>
                <div className="rs-muted">sha256 <Sha value={s.rawSha256} /> · {s.tool ?? "tool not declared"} · <When date={s.createdAt} /></div>
                {s.warnings.length > 0 && <ul style={{ margin: "4px 0 0", paddingLeft: 16 }} className="st-attention">{s.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
              </div>
            ))}
          </div>
        </section>
        <section className="rs-card" aria-labelledby="lic">
          <header><h2 id="lic">Licenses</h2></header>
          <table className="rs-table">
            <tbody>
              {data.licenseStats.map((l) => (
                <tr key={l.license}><td>{l.license}</td><td className="num">{l.n}</td></tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
    </div>
  );
}

export async function VulnerabilitiesTab({ p, ctx, members }: P & { members: Map<string, string> }) {
  const triage = can(ctx.role, "vuln.triage");
  const { tracker, links } = await withOrg(ctx.org.id, async (tx) => ({ tracker: await getTracker(tx), links: await issueLinksFor(tx, "vulnerability_occurrence", p.findings.map((f) => f.id)) }));
  const decide = can(ctx.role, "vuln.decide");
  if (!p.latestScan)
    return <div className="rs-card rs-empty"><strong>No vulnerability snapshot yet</strong>Attach an SBOM; Relaseal queries OSV.dev for every versioned component.</div>;
  return (
    <section className="rs-card" aria-labelledby="vulns">
      <header>
        <h2 id="vulns">Findings at latest snapshot ({p.findings.length})</h2>
        <span className="rs-small rs-muted">
          Source: {p.latestScan.provider.toUpperCase()} · {p.latestScan.componentsQueried} components queried · <When date={p.latestScan.completedAt ?? p.latestScan.startedAt} time />
        </span>
      </header>
      {p.latestScan.status === "failed" && <p className="rs-alert error" style={{ margin: 12 }}>Latest scan failed: {p.latestScan.error}</p>}
      {p.latestScan.status === "running" && (
        <p className="rs-alert info" style={{ margin: 12 }}>A vulnerability scan is in progress. Findings below are from the previous completed scan; refresh in a moment.</p>
      )}
      {p.findings.length === 0 && p.latestScan.status === "running" ? null : p.findings.length === 0 ? (
        <div className="rs-empty"><strong>No known vulnerabilities</strong>OSV reported no advisories for the components of this release at scan time.</div>
      ) : (
        p.findings.map((f) => (
          <details key={f.id} className="rs-details">
            <summary>
              <span className="rs-row" style={{ gap: 10, minWidth: 0 }}>
                <Severity value={f.severity} />
                <span className="rs-mono">{f.vulnerabilityId}</span>
                {f.aliases.filter((a) => a.startsWith("CVE-")).slice(0, 2).map((a) => <span key={a} className="rs-mono rs-muted">{a}</span>)}
                <span className="rs-small">{f.componentName}@{f.componentVersion}</span>
              </span>
              <FindingStatus value={f.status} />
            </summary>
            <div className="rs-inner">
              <div className="rs-row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                <p className="rs-small" style={{ margin: 0, flex: 1, minWidth: 0 }}>{f.summary ?? "No summary provided by the source."}</p>
                <IssueControl slug={ctx.org.slug} entityType="vulnerability_occurrence" entityId={f.id} provider={tracker?.provider ?? null} link={links.get(f.id)} canCreate={triage} />
              </div>
              <dl className="rs-kv">
                <dt>Package URL</dt><dd className="rs-mono rs-break">{f.purl ?? f.componentIdentity}</dd>
                <dt>Fixed in</dt><dd className="rs-mono">{f.fixedVersions.length ? f.fixedVersions.join(", ") : "No fixed version published"}</dd>
                <dt>First detected</dt><dd><When date={f.firstDetectedAt} time /></dd>
                <dt>References</dt>
                <dd>
                  <a className="rs-link rs-small" href={`https://osv.dev/vulnerability/${encodeURIComponent(f.vulnerabilityId)}`} target="_blank" rel="noreferrer noopener">osv.dev</a>
                  {f.referenceUrls.slice(0, 3).map((u) => (
                    <span key={u}> · <ExternalLink href={u}>{new URL(u).hostname}</ExternalLink></span>
                  ))}
                </dd>
              </dl>
              {f.decisions.length > 0 && (
                <div>
                  <h3 className="rs-h2" style={{ fontSize: 12 }}>Decision history</h3>
                  <ol className="rs-timeline">
                    {f.decisions.map((d) => (
                      <li key={d.id}>
                        <strong>{STATUS_LABEL[d.status]}</strong> <span className="rs-muted">VEX {d.vexStatus.replace(/_/g, " ")}</span>
                        {d.justification && <span className="rs-muted"> · {d.justification.replace(/_/g, " ")}</span>}
                        <div>{d.impactStatement ?? d.actionStatement}</div>
                        <div className="rs-muted">
                          {members.get(d.actorUserId) ?? "Former member"} · <When date={d.createdAt} time />
                          {d.ticketUrl && <> · <ExternalLink href={d.ticketUrl}>ticket</ExternalLink></>}
                        </div>
                      </li>
                    ))}
                  </ol>
                </div>
              )}
              {triage ? (
                <ActionForm action={decisionAction.bind(null, ctx.org.slug, f.id)} resetOnSuccess>
                  <DecisionFields justifications={JUSTIFICATION_LABEL} allowDecide={decide} />
                  <label className="rs-field">
                    <span>Reason / impact statement</span>
                    <textarea className="rs-textarea" name="statement" required minLength={10} maxLength={4000} placeholder="Why this decision is correct, and what evidence supports it." />
                  </label>
                  <label className="rs-field"><span>Ticket link (optional)</span><input className="rs-input" type="url" name="ticketUrl" placeholder="https://jira.example.com/browse/SEC-382" /></label>
                  <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Recording…">Record decision</SubmitButton></div>
                </ActionForm>
              ) : (
                <p className="rs-small rs-muted">Your role can view but not decide on findings.</p>
              )}
            </div>
          </details>
        ))
      )}
    </section>
  );
}

export function EvidenceTab({ p }: { p: PassportView }) {
  return (
    <section className="rs-card" aria-labelledby="ev">
      <header>
        <h2 id="ev">Evidence ledger ({p.evidence.length} active records)</h2>
        <span className="rs-small rs-muted">Superseded records are retained and visible in the audit trail</span>
      </header>
      {p.evidence.length === 0 ? (
        <div className="rs-empty"><strong>No evidence captured yet</strong></div>
      ) : (
        <div className="rs-table-wrap">
          <table className="rs-table stack">
            <thead><tr><th>Type</th><th>Evidence</th><th>Source</th><th>Source time</th><th>Captured</th><th>Content hash</th></tr></thead>
            <tbody>
              {p.evidence.map((e) => (
                <tr key={e.id}>
                  <td data-label="Type"><span className="rs-chip">{EVIDENCE_TYPE_LABEL[e.type] ?? e.type}</span></td>
                  <td data-label="Evidence"><ExternalLink href={e.sourceUrl}>{e.title}</ExternalLink><div className="rs-mono rs-muted rs-break" style={{ fontSize: 10.5 }}>{e.externalId}</div></td>
                  <td data-label="Source">{e.source} <span className="rs-muted">· {e.sourceType.replace(/_/g, " ")}</span></td>
                  <td data-label="Source time"><When date={e.sourceTimestamp} time /></td>
                  <td data-label="Captured"><When date={e.capturedAt} time /></td>
                  <td data-label="Hash"><Sha value={e.contentHash} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export async function ChangesTab({ p, ctx }: P) {
  const prevId = await withOrg(ctx.org.id, (tx) => previousReleaseId(tx, p.product.id, p.release.version));
  if (!prevId) return <div className="rs-card rs-empty"><strong>First tracked release</strong>There is no earlier release of this product to compare with.</div>;
  const { from, diff } = await withOrg(ctx.org.id, (tx) => releaseDiff(tx, prevId, p.release.id));
  let commits: { total: number; list: { sha: string; message: string; authorName: string | null }[]; url: string | null } | null = null;
  if (p.repository && from.release.tagName && p.release.tagName) {
    try {
      const conn = await withOrg(ctx.org.id, async (tx) => {
        const { providerConnections } = await import("@/server/db/schema");
        const { eq } = await import("drizzle-orm");
        const [c] = await tx.select().from(providerConnections).where(eq(providerConnections.id, p.repository!.connectionId));
        return c;
      });
      const cmp = await providerFor(conn).compare({ owner: p.repository.owner, name: p.repository.name }, from.release.tagName, p.release.tagName);
      commits = { total: cmp.totalCommits, list: cmp.commits.slice(-30).reverse(), url: cmp.htmlUrl };
    } catch (e) {
      log.warn("diff.compare_failed", { error: e });
    }
  }
  return <DiffView diff={diff} fromVersion={from.release.version} toVersion={p.release.version} commits={commits} />;
}

export function DiffView({
  diff,
  fromVersion,
  toVersion,
  commits,
}: {
  diff: Awaited<ReturnType<typeof releaseDiff>>["diff"];
  fromVersion: string;
  toVersion: string;
  commits: { total: number; list: { sha: string; message: string; authorName: string | null }[]; url: string | null } | null;
}) {
  const c = diff.components;
  return (
    <div className="rs-stack">
      <div className="rs-grid cols-4">
        <div className="rs-card rs-stat"><b>{commits ? commits.total : "—"}</b><span>Commits {fromVersion} → {toVersion}</span></div>
        <div className="rs-card rs-stat"><b><span className="rs-diff-add">+{c.added.length}</span> <span className="rs-diff-del">−{c.removed.length}</span> <span className="rs-diff-chg">~{c.changed.length}</span></b><span>Components added / removed / changed</span></div>
        <div className="rs-card rs-stat"><b><span className="rs-diff-del">{diff.findings.introduced.length}</span> / <span className="rs-diff-add">{diff.findings.resolved.length}</span></b><span>Findings introduced / resolved</span></div>
        <div className="rs-card rs-stat"><b>{diff.components.licenseChanges.length}</b><span>License changes</span></div>
      </div>
      {!diff.sbomComparable && <p className="rs-alert warn">One of the releases has no SBOM, so component and vulnerability changes are incomplete.</p>}
      <div className="rs-grid cols-2">
        <section className="rs-card" aria-labelledby="dc">
          <header><h2 id="dc">Component changes</h2></header>
          <div className="rs-table-wrap">
            <table className="rs-table">
              <tbody>
                {c.added.map((x) => <tr key={`a${x.identity}${x.version}`}><td className="rs-diff-add">+ added</td><td>{x.name}</td><td className="rs-mono">{x.version}</td></tr>)}
                {c.removed.map((x) => <tr key={`r${x.identity}${x.version}`}><td className="rs-diff-del">− removed</td><td>{x.name}</td><td className="rs-mono">{x.version}</td></tr>)}
                {c.changed.map((x) => <tr key={`c${x.identity}`}><td className="rs-diff-chg">~ changed</td><td>{x.name}</td><td className="rs-mono">{x.from.join(", ")} → {x.to.join(", ")}</td></tr>)}
                {c.licenseChanges.map((x) => <tr key={`l${x.identity}`}><td className="rs-diff-chg">license</td><td>{x.name}</td><td>{x.from.join(", ") || "none"} → {x.to.join(", ") || "none"}</td></tr>)}
                {!c.added.length && !c.removed.length && !c.changed.length && !c.licenseChanges.length && <tr><td className="rs-muted">No component changes ({c.unchanged} unchanged)</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
        <section className="rs-card" aria-labelledby="dv">
          <header><h2 id="dv">Vulnerability changes</h2></header>
          <div className="rs-table-wrap">
            <table className="rs-table">
              <tbody>
                {diff.findings.introduced.map((f) => <tr key={`i${f.vulnerabilityId}${f.componentIdentity}`}><td className="rs-diff-del">new</td><td><Severity value={f.severity} /></td><td className="rs-mono">{f.vulnerabilityId}</td><td>{f.componentIdentity.split(":").pop()}@{f.componentVersion}</td></tr>)}
                {diff.findings.resolved.map((f) => <tr key={`r${f.vulnerabilityId}${f.componentIdentity}`}><td className="rs-diff-add">resolved</td><td><Severity value={f.severity} /></td><td className="rs-mono">{f.vulnerabilityId}</td><td>{f.componentIdentity.split(":").pop()}</td></tr>)}
                {diff.findings.statusChanged.map((s) => <tr key={`s${s.finding.vulnerabilityId}${s.finding.componentIdentity}`}><td className="rs-diff-chg">decision</td><td><Severity value={s.finding.severity} /></td><td className="rs-mono">{s.finding.vulnerabilityId}</td><td>{STATUS_LABEL[s.from as keyof typeof STATUS_LABEL] ?? s.from} → {STATUS_LABEL[s.to as keyof typeof STATUS_LABEL] ?? s.to}</td></tr>)}
                {!diff.findings.introduced.length && !diff.findings.resolved.length && !diff.findings.statusChanged.length && <tr><td className="rs-muted">No vulnerability changes ({diff.findings.carried} carried over)</td></tr>}
              </tbody>
            </table>
          </div>
        </section>
        <section className="rs-card" aria-labelledby="dk">
          <header><h2 id="dk">Checks & tests</h2></header>
          <table className="rs-table">
            <tbody>
              {diff.checks.added.map((x) => <tr key={`a${x.name}`}><td className="rs-diff-add">+ new</td><td>{x.name}</td><td>{x.conclusion}</td></tr>)}
              {diff.checks.removed.map((x) => <tr key={`r${x.name}`}><td className="rs-diff-del">− gone</td><td>{x.name}</td><td>{x.conclusion}</td></tr>)}
              {diff.checks.changed.map((x) => <tr key={`c${x.name}`}><td className="rs-diff-chg">~ result</td><td>{x.name}</td><td>{x.from} → {x.to}</td></tr>)}
              {!diff.checks.added.length && !diff.checks.removed.length && !diff.checks.changed.length && <tr><td className="rs-muted">No check changes</td></tr>}
            </tbody>
          </table>
        </section>
        <section className="rs-card" aria-labelledby="dcm">
          <header>
            <h2 id="dcm">Commits</h2>
            {commits?.url && <a className="rs-link rs-small" href={commits.url} target="_blank" rel="noreferrer noopener">Compare on GitHub</a>}
          </header>
          {commits ? (
            <table className="rs-table">
              <tbody>
                {commits.list.map((cm) => <tr key={cm.sha}><td><Sha value={cm.sha} /></td><td>{cm.message.split("\n")[0]}</td><td className="rs-muted">{cm.authorName}</td></tr>)}
                {commits.total > commits.list.length && <tr><td colSpan={3} className="rs-muted">…and {commits.total - commits.list.length} more</td></tr>}
              </tbody>
            </table>
          ) : (
            <div className="rs-empty">Commit comparison requires both releases to come from a connected repository.</div>
          )}
        </section>
      </div>
      <section className="rs-card" aria-labelledby="de">
        <header><h2 id="de">Evidence shape</h2><span className="rs-small rs-muted">Records per evidence type</span></header>
        <table className="rs-table">
          <tbody>
            {diff.evidence.byType.map((t) => (
              <tr key={t.type}>
                <td>{EVIDENCE_TYPE_LABEL[t.type] ?? t.type}</td>
                <td className="rs-mono">{t.from} → {t.to}</td>
                <td className={t.to > t.from ? "rs-diff-add" : "rs-diff-del"}>{t.to > t.from ? `+${t.to - t.from}` : t.to - t.from}</td>
              </tr>
            ))}
            {diff.evidence.documentsAdded.map((d) => <tr key={`a${d}`}><td>Document</td><td colSpan={2} className="rs-diff-add">+ {d}</td></tr>)}
            {diff.evidence.documentsRemoved.map((d) => <tr key={`r${d}`}><td>Document</td><td colSpan={2} className="rs-diff-del">− {d}</td></tr>)}
            {!diff.evidence.byType.length && !diff.evidence.documentsAdded.length && !diff.evidence.documentsRemoved.length && <tr><td className="rs-muted">Same evidence shape in both releases</td></tr>}
          </tbody>
        </table>
      </section>
    </div>
  );
}

export function GovernanceTab({ p, ctx, members }: P & { members: Map<string, string> }) {
  const blocking = p.completeness.items.filter((i) => i.key !== "approval" && i.state !== "complete");
  const latest = p.approvals[0];
  return (
    <div className="rs-grid cols-2">
      <section className="rs-card" aria-labelledby="risk">
        <header><h2 id="risk">Release risk review</h2></header>
        <div className="rs-body rs-stack">
          {p.riskReviews.length > 0 && (
            <ol className="rs-timeline">
              {p.riskReviews.map((r) => (
                <li key={r.id}>
                  <strong>{r.outcome.replace(/_/g, " ")}</strong>
                  <div style={{ whiteSpace: "pre-wrap" }}>{r.summary}</div>
                  {r.residualRisks && <div className="rs-muted" style={{ whiteSpace: "pre-wrap" }}>Residual: {r.residualRisks}</div>}
                  <div className="rs-muted">{members.get(r.actorUserId) ?? "Former member"} · <When date={r.createdAt} time /></div>
                </li>
              ))}
            </ol>
          )}
          {can(ctx.role, "risk.review") ? (
            <ActionForm action={riskReviewAction.bind(null, ctx.org.slug, p.release.id)} resetOnSuccess>
              <label className="rs-field">
                <span>Outcome</span>
                <select className="rs-select" name="outcome" defaultValue="acceptable">
                  <option value="acceptable">Acceptable</option>
                  <option value="acceptable_with_conditions">Acceptable with conditions</option>
                  <option value="not_acceptable">Not acceptable</option>
                </select>
              </label>
              <label className="rs-field"><span>Summary</span><textarea className="rs-textarea" name="summary" required minLength={10} placeholder="What changed, what was assessed, and why the residual risk is acceptable." /></label>
              <label className="rs-field"><span>Residual risks (optional)</span><textarea className="rs-textarea" name="residualRisks" /></label>
              <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel="Recording…">Record review</SubmitButton></div>
            </ActionForm>
          ) : (
            <p className="rs-small rs-muted">Risk reviews are recorded by Security, Admin or Owner roles.</p>
          )}
        </div>
      </section>
      <section className="rs-card" aria-labelledby="approve">
        <header><h2 id="approve">Approval</h2><ApprovalChip approval={latest} digest={p.digest} /></header>
        <div className="rs-body rs-stack">
          <p className="rs-small rs-muted" style={{ margin: 0 }}>
            An approval signs the passport digest. If any evidence changes afterwards, the digest changes and the approval is shown as stale.
          </p>
          <div className="rs-digest"><span>current</span><code>{p.digest}</code></div>
          {p.approvals.length > 0 && (
            <ol className="rs-timeline">
              {p.approvals.map((a) => (
                <li key={a.id}>
                  <strong>{a.decision}</strong> by {members.get(a.actorUserId) ?? "Former member"} ({a.actorRole.toLowerCase()}) · <When date={a.createdAt} time />
                  <div className="rs-mono rs-muted" style={{ fontSize: 10.5 }}>{a.passportDigest}{a.passportDigest === p.digest ? " (current)" : " (earlier evidence)"}</div>
                  {a.comment && <div>{a.comment}</div>}
                </li>
              ))}
            </ol>
          )}
          {can(ctx.role, "release.approve") ? (
            <>
              {blocking.length > 0 && <p className="rs-alert warn">Approval is blocked until these are complete: {blocking.map((b) => b.label).join(", ")}.</p>}
              <ActionForm action={approvalAction.bind(null, ctx.org.slug, p.release.id)}>
                <input type="hidden" name="digest" value={p.digest} />
                <label className="rs-field"><span>Comment (optional)</span><textarea className="rs-textarea" name="comment" maxLength={4000} /></label>
                <div className="rs-row">
                  {latest?.decision === "approved" && <SubmitButton className="rs-btn danger" name="decision" value="revoked" pendingLabel="Revoking…">Revoke</SubmitButton>}
                  {blocking.length ? (
                    <button type="button" className="rs-btn primary" disabled aria-disabled>Approve at this digest</button>
                  ) : (
                    <SubmitButton name="decision" value="approved" pendingLabel="Approving…">Approve at this digest</SubmitButton>
                  )}
                </div>
              </ActionForm>
            </>
          ) : (
            <p className="rs-small rs-muted">Approvals are given by Security, Admin or Owner roles.</p>
          )}
        </div>
      </section>
    </div>
  );
}

export async function AuditTab({ p, ctx, members }: P & { members: Map<string, string> }) {
  const events = await withOrg(ctx.org.id, (tx) => auditPage(tx, { releaseId: p.release.id, limit: 200 }));
  return (
    <section className="rs-card" aria-labelledby="aud">
      <header><h2 id="aud">Audit trail for {p.release.version}</h2><Link className="rs-link rs-small" href={`/app/${ctx.org.slug}/audit`}>Organization audit log</Link></header>
      <AuditTable events={events} members={members} />
    </section>
  );
}

export function AuditTable({ events, members }: { events: Awaited<ReturnType<typeof auditPage>>; members: Map<string, string> }) {
  if (!events.length) return <div className="rs-empty">No events.</div>;
  return (
    <div className="rs-table-wrap">
      <table className="rs-table stack">
        <thead><tr><th>#</th><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Entity</th><th>Details</th><th>Hash</th></tr></thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.id}>
              <td data-label="#" className="rs-mono rs-muted">{e.id}</td>
              <td data-label="Time"><When date={e.createdAt} time /></td>
              <td data-label="Actor">{e.actorType === "user" ? members.get(e.actorId ?? "") ?? "Former member" : <span className="rs-muted">{e.actorType}</span>}</td>
              <td data-label="Action" className="rs-mono">{e.action}</td>
              <td data-label="Entity" className="rs-muted">{e.entityType}</td>
              <td data-label="Details" className="rs-small rs-muted rs-break" style={{ maxWidth: 360 }}>
                {Object.entries(e.metadata).filter(([k]) => !["releaseId", "contentHash"].includes(k)).slice(0, 4).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join(" · ")}
              </td>
              <td data-label="Hash"><Sha value={e.hash} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
