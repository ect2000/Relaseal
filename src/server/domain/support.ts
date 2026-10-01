// Support lifecycle: which releases are currently supported under a product's policy.
// Implements the manufacturer's own declared policy only; it does not infer legal
// obligations.
import { parseSemver, sortReleases } from "./versions";

export type ReleaseRule = "all" | "latest_minor_per_major" | "latest_only" | "explicit";

export interface SupportPolicyFacts {
  supportStart: string; // YYYY-MM-DD
  supportEnd: string;
  releaseRule: ReleaseRule;
}

export interface ReleaseSupport {
  id: string;
  version: string;
  supported: boolean;
  supportEnd: string | null;
  reason: string;
}

export function computeSupport<T extends { id: string; version: string; publishedAt: Date | null; supportEnd: string | null }>(
  policy: SupportPolicyFacts | null,
  releases: T[],
  today: string,
): ReleaseSupport[] {
  const sorted = sortReleases(releases);
  if (!policy) return sorted.map((r) => ({ id: r.id, version: r.version, supported: false, supportEnd: r.supportEnd, reason: "No support policy" }));
  const productActive = today >= policy.supportStart && today <= policy.supportEnd;
  const latestPerMajor = new Set<string>();
  const seenMajor = new Set<string>();
  for (const r of sorted) {
    const s = parseSemver(r.version);
    const major = s ? String(s.major) : r.version;
    if (s && s.pre.length) continue;
    if (!seenMajor.has(major)) {
      seenMajor.add(major);
      latestPerMajor.add(r.id);
    }
  }
  const latestStable = sorted.find((r) => !(parseSemver(r.version)?.pre.length)) ?? sorted[0];
  return sorted.map((r) => {
    const end = r.supportEnd ?? policy.supportEnd;
    if (r.supportEnd) {
      const ok = today <= r.supportEnd;
      return { id: r.id, version: r.version, supported: ok, supportEnd: r.supportEnd, reason: ok ? "Release-specific support end" : "Release-specific support ended" };
    }
    if (!productActive) return { id: r.id, version: r.version, supported: false, supportEnd: end, reason: today > policy.supportEnd ? "Product support period ended" : "Support period not started" };
    switch (policy.releaseRule) {
      case "all":
        return { id: r.id, version: r.version, supported: true, supportEnd: end, reason: "All releases supported" };
      case "latest_only":
        return { id: r.id, version: r.version, supported: r.id === latestStable?.id, supportEnd: end, reason: r.id === latestStable?.id ? "Latest release" : "Superseded by a newer release" };
      case "latest_minor_per_major":
        return { id: r.id, version: r.version, supported: latestPerMajor.has(r.id), supportEnd: end, reason: latestPerMajor.has(r.id) ? "Latest release of its major version" : "Superseded within its major version" };
      case "explicit":
        return { id: r.id, version: r.version, supported: false, supportEnd: null, reason: "Not listed as supported" };
    }
  });
}
