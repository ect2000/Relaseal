// Release ordering. Semantic versions (optional leading "v") sort semver-wise;
// anything else falls back to publish date, then natural string comparison.
const SEMVER = /^v?(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

export function parseSemver(v: string) {
  const m = SEMVER.exec(v.trim());
  if (!m) return null;
  return { major: +m[1], minor: +m[2], patch: m[3] ? +m[3] : 0, pre: m[4]?.split(".") ?? [] };
}

export function compareVersions(a: string, b: string): number {
  const x = parseSemver(a),
    y = parseSemver(b);
  if (x && y) {
    for (const k of ["major", "minor", "patch"] as const) if (x[k] !== y[k]) return x[k] - y[k];
    if (!x.pre.length || !y.pre.length) return y.pre.length - x.pre.length;
    for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
      const p = x.pre[i],
        q = y.pre[i];
      if (p === undefined) return -1;
      if (q === undefined) return 1;
      const pn = /^\d+$/.test(p),
        qn = /^\d+$/.test(q);
      if (pn && qn && +p !== +q) return +p - +q;
      if (pn !== qn) return pn ? -1 : 1;
      if (p !== q) return p < q ? -1 : 1;
    }
    return 0;
  }
  return a.localeCompare(b, "en", { numeric: true });
}

/** Most recent first. */
export function sortReleases<T extends { version: string; publishedAt: Date | null }>(rows: T[]): T[] {
  return [...rows].sort((a, b) => {
    const sa = parseSemver(a.version),
      sb = parseSemver(b.version);
    if (sa && sb) return compareVersions(b.version, a.version);
    const ta = a.publishedAt?.getTime() ?? 0,
      tb = b.publishedAt?.getTime() ?? 0;
    return tb - ta || compareVersions(b.version, a.version);
  });
}

/** The release immediately preceding `version` among `rows` (same product). */
export function previousRelease<T extends { version: string; publishedAt: Date | null }>(
  rows: T[],
  version: string,
): T | undefined {
  const sorted = sortReleases(rows);
  const i = sorted.findIndex((r) => r.version === version);
  return i >= 0 ? sorted[i + 1] : undefined;
}
