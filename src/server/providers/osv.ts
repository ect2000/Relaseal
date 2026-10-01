// OSV.dev vulnerability provider (https://google.github.io/osv.dev/api/).
// OSV aggregates GitHub Security Advisories, PyPA, Go, RustSec, etc. Relaseal records
// the source of each finding; it is not an authoritative vulnerability database.
import type { Fetch } from "./github/provider";
import {
  ProviderError,
  type VulnerabilityProvider,
  type VulnerabilityQuery,
  type VulnerabilityRecord,
} from "./types";
import { OSV_ECOSYSTEMS } from "@/server/domain/purl";

const OSV = "https://api.osv.dev/v1";
const BATCH = 500;

type J = Record<string, unknown>;

/** Maps an OSV record to the normalized shape; severity from database_specific or CVSS. */
export function normalizeOsv(v: J, query?: VulnerabilityQuery): VulnerabilityRecord {
  const dbs = (v.database_specific ?? {}) as J;
  const label = typeof dbs.severity === "string" ? dbs.severity.toUpperCase() : null;
  const sevList = Array.isArray(v.severity) ? (v.severity as J[]) : [];
  const cvss = sevList.find((s) => typeof s.score === "string" && String(s.type).startsWith("CVSS"));
  const vector = cvss ? String(cvss.score) : null;
  const fixed = new Set<string>();
  for (const a of Array.isArray(v.affected) ? (v.affected as J[]) : []) {
    const pkg = (a.package ?? {}) as J;
    if (query && typeof pkg.name === "string" && pkg.name.toLowerCase() !== query.name.toLowerCase() && !query.purl) continue;
    for (const r of Array.isArray(a.ranges) ? (a.ranges as J[]) : [])
      for (const e of Array.isArray(r.events) ? (r.events as J[]) : [])
        if (typeof e.fixed === "string" && r.type !== "GIT") fixed.add(e.fixed);
  }
  const severity =
    label === "CRITICAL" || label === "HIGH" || label === "LOW"
      ? label
      : label === "MODERATE" || label === "MEDIUM"
        ? "MEDIUM"
        : "UNKNOWN";
  const date = (x: unknown) => (typeof x === "string" && !Number.isNaN(Date.parse(x)) ? new Date(x) : null);
  return {
    id: String(v.id),
    aliases: Array.isArray(v.aliases) ? (v.aliases as unknown[]).map(String).slice(0, 20) : [],
    summary: typeof v.summary === "string" ? v.summary.slice(0, 500) : null,
    severity,
    cvssVector: vector,
    publishedAt: date(v.published),
    modifiedAt: date(v.modified),
    referenceUrls: (Array.isArray(v.references) ? (v.references as J[]) : [])
      .map((r) => r.url)
      .filter((u): u is string => typeof u === "string" && /^https?:\/\//.test(u))
      .slice(0, 10),
    fixedVersions: [...fixed].slice(0, 20),
  };
}

export function osvQuery(q: VulnerabilityQuery): J | null {
  if (!q.version) return null;
  if (q.purl && /^pkg:[a-z]/.test(q.purl)) {
    // OSV rejects purls that also carry qualifiers it does not understand; strip them.
    const purl = q.purl.split("?")[0].split("#")[0];
    return purl.includes("@") ? { package: { purl } } : { package: { purl }, version: q.version };
  }
  const eco = q.ecosystem ? OSV_ECOSYSTEMS[q.ecosystem] : undefined;
  return eco ? { package: { name: q.name, ecosystem: eco }, version: q.version } : null;
}

export class OsvProvider implements VulnerabilityProvider {
  readonly id = "osv";
  constructor(private fetchImpl: Fetch = fetch) {}

  private async post(path: string, body: unknown) {
    const res = await this.fetchImpl(`${OSV}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "Relaseal" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(30000),
      cache: "no-store",
    });
    if (!res.ok) throw new ProviderError(`OSV error ${res.status}`, res.status, res.status >= 500 || res.status === 429);
    return (await res.json()) as J;
  }

  private detailCache = new Map<string, J>();
  private async details(id: string): Promise<J> {
    const hit = this.detailCache.get(id);
    if (hit) return hit;
    const res = await this.fetchImpl(`${OSV}/vulns/${encodeURIComponent(id)}`, {
      signal: AbortSignal.timeout(20000),
      cache: "no-store",
      headers: { "User-Agent": "Relaseal" },
    });
    if (!res.ok) throw new ProviderError(`OSV error ${res.status}`, res.status, res.status >= 500 || res.status === 429);
    const body = (await res.json()) as J;
    this.detailCache.set(id, body);
    return body;
  }

  async query(queries: VulnerabilityQuery[]): Promise<VulnerabilityRecord[][]> {
    const results: VulnerabilityRecord[][] = queries.map(() => []);
    const indexed = queries.map((q, i) => ({ i, body: osvQuery(q) })).filter((x) => x.body);
    for (let start = 0; start < indexed.length; start += BATCH) {
      const chunk = indexed.slice(start, start + BATCH);
      const res = await this.post("/querybatch", { queries: chunk.map((c) => c.body) });
      const batch = Array.isArray(res.results) ? (res.results as J[]) : [];
      // querybatch returns ids only; hydrate each unique id once.
      const ids = new Set<string>();
      batch.forEach((r) => (Array.isArray(r.vulns) ? (r.vulns as J[]) : []).forEach((v) => ids.add(String(v.id))));
      const detail = new Map<string, J>();
      const list = [...ids];
      for (let k = 0; k < list.length; k += 8) {
        await Promise.all(list.slice(k, k + 8).map(async (id) => detail.set(id, await this.details(id))));
      }
      batch.forEach((r, j) => {
        const q = queries[chunk[j].i];
        results[chunk[j].i] = (Array.isArray(r.vulns) ? (r.vulns as J[]) : [])
          .map((v) => detail.get(String(v.id)))
          .filter((v): v is J => !!v && !v.withdrawn)
          .map((v) => normalizeOsv(v, q));
      });
    }
    return results;
  }
}
