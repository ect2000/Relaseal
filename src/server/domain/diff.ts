// Release diff: compares two release snapshots. Pure and deterministic.

export interface SnapshotComponent {
  identity: string;
  name: string;
  version: string;
  licenses: string[];
}
export interface SnapshotFinding {
  vulnerabilityId: string;
  componentIdentity: string;
  componentVersion: string;
  severity: string;
  status: string;
}
export interface SnapshotCheck {
  name: string;
  category: string;
  conclusion: string | null;
}
export interface SnapshotEvidence {
  type: string;
  source: string;
  externalId: string;
  title: string;
  contentHash: string;
}
export interface ReleaseSnapshot {
  version: string;
  hasSbom: boolean;
  components: SnapshotComponent[];
  findings: SnapshotFinding[];
  checks: SnapshotCheck[];
  evidence: SnapshotEvidence[];
}

export interface ComponentChange {
  identity: string;
  name: string;
  from: string[];
  to: string[];
}

export interface ReleaseDiff {
  from: string;
  to: string;
  sbomComparable: boolean;
  components: {
    added: SnapshotComponent[];
    removed: SnapshotComponent[];
    changed: ComponentChange[];
    licenseChanges: { identity: string; name: string; from: string[]; to: string[] }[];
    unchanged: number;
  };
  findings: {
    introduced: SnapshotFinding[];
    resolved: SnapshotFinding[];
    statusChanged: { finding: SnapshotFinding; from: string; to: string }[];
    carried: number;
  };
  checks: {
    added: SnapshotCheck[];
    removed: SnapshotCheck[];
    changed: { name: string; from: string | null; to: string | null }[];
  };
  /**
   * Evidence is release-specific (run ids, asset ids differ), so releases are compared
   * by evidence shape: how many records of each type each release has. Documents are
   * additionally listed by title because they are human-curated.
   */
  evidence: {
    byType: { type: string; from: number; to: number }[];
    documentsAdded: string[];
    documentsRemoved: string[];
  };
}

function groupVersions(list: SnapshotComponent[]) {
  const m = new Map<string, { name: string; versions: Set<string>; licenses: Set<string>; items: SnapshotComponent[] }>();
  for (const c of list) {
    const g = m.get(c.identity) ?? { name: c.name, versions: new Set(), licenses: new Set(), items: [] };
    g.versions.add(c.version);
    c.licenses.forEach((l) => g.licenses.add(l));
    g.items.push(c);
    m.set(c.identity, g);
  }
  return m;
}

const sorted = (s: Set<string>) => [...s].sort();
const same = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);
const byIdentity = (a: { identity: string }, b: { identity: string }) => (a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0);

/**
 * Findings are matched on vulnerability + component identity (not version), so a
 * vulnerability that persists across a version bump is "carried", not "resolved and
 * re-introduced".
 */
const findingKey = (f: SnapshotFinding) => `${f.vulnerabilityId}|${f.componentIdentity}`;
const checkKey = (c: SnapshotCheck) => c.name;

export function diffReleases(from: ReleaseSnapshot, to: ReleaseSnapshot): ReleaseDiff {
  const a = groupVersions(from.components),
    b = groupVersions(to.components);
  const added: SnapshotComponent[] = [],
    removed: SnapshotComponent[] = [],
    changed: ComponentChange[] = [],
    licenseChanges: ReleaseDiff["components"]["licenseChanges"] = [];
  let unchanged = 0;
  for (const [id, g] of b) {
    const prev = a.get(id);
    if (!prev) {
      added.push(...g.items);
      continue;
    }
    const fv = sorted(prev.versions),
      tv = sorted(g.versions);
    if (!same(fv, tv)) changed.push({ identity: id, name: g.name, from: fv, to: tv });
    else unchanged++;
    const fl = sorted(prev.licenses),
      tl = sorted(g.licenses);
    if (!same(fl, tl)) licenseChanges.push({ identity: id, name: g.name, from: fl, to: tl });
  }
  for (const [id, g] of a) if (!b.has(id)) removed.push(...g.items);

  const fa = new Map(from.findings.map((f) => [findingKey(f), f])),
    fb = new Map(to.findings.map((f) => [findingKey(f), f]));
  const introduced = [...fb].filter(([k]) => !fa.has(k)).map(([, f]) => f);
  const resolved = [...fa].filter(([k]) => !fb.has(k)).map(([, f]) => f);
  const statusChanged = [...fb]
    .filter(([k, f]) => fa.has(k) && fa.get(k)!.status !== f.status)
    .map(([k, f]) => ({ finding: f, from: fa.get(k)!.status, to: f.status }));
  const carried = [...fb.keys()].filter((k) => fa.has(k)).length;

  const ca = new Map(from.checks.map((c) => [checkKey(c), c])),
    cb = new Map(to.checks.map((c) => [checkKey(c), c]));
  const countByType = (list: SnapshotEvidence[]) => {
    const m = new Map<string, number>();
    list.forEach((e) => m.set(e.type, (m.get(e.type) ?? 0) + 1));
    return m;
  };
  const ta = countByType(from.evidence),
    tb = countByType(to.evidence);
  const types = [...new Set([...ta.keys(), ...tb.keys()])].sort();
  const docs = (list: SnapshotEvidence[]) => new Set(list.filter((e) => e.type === "DOCUMENT").map((e) => e.title));
  const da = docs(from.evidence),
    db = docs(to.evidence);

  const sev = (f: SnapshotFinding) => ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"].indexOf(f.severity);
  const bySeverity = (x: SnapshotFinding, y: SnapshotFinding) => sev(x) - sev(y) || x.vulnerabilityId.localeCompare(y.vulnerabilityId);

  return {
    from: from.version,
    to: to.version,
    sbomComparable: from.hasSbom && to.hasSbom,
    components: {
      added: added.sort(byIdentity),
      removed: removed.sort(byIdentity),
      changed: changed.sort(byIdentity),
      licenseChanges: licenseChanges.sort(byIdentity),
      unchanged,
    },
    findings: {
      introduced: introduced.sort(bySeverity),
      resolved: resolved.sort(bySeverity),
      statusChanged,
      carried,
    },
    checks: {
      added: [...cb].filter(([k]) => !ca.has(k)).map(([, c]) => c),
      removed: [...ca].filter(([k]) => !cb.has(k)).map(([, c]) => c),
      changed: [...cb]
        .filter(([k, c]) => ca.has(k) && ca.get(k)!.conclusion !== c.conclusion)
        .map(([k, c]) => ({ name: k, from: ca.get(k)!.conclusion, to: c.conclusion })),
    },
    evidence: {
      byType: types.map((type) => ({ type, from: ta.get(type) ?? 0, to: tb.get(type) ?? 0 })).filter((t) => t.from !== t.to),
      documentsAdded: [...db].filter((t) => !da.has(t)).sort(),
      documentsRemoved: [...da].filter((t) => !db.has(t)).sort(),
    },
  };
}
