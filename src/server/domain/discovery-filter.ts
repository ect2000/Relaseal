// Namespace filter for repository discovery ("acme/platform, acme/firmware").

export function parseFilter(raw: string | null | undefined): string[] {
  return (raw ?? "")
    .split(/[,\n]/)
    .map((p) => p.trim().replace(/^\/+|\/+$/g, "").toLowerCase())
    .filter(Boolean)
    .slice(0, 20);
}

export function matchesFilter(fullName: string, prefixes: string[]) {
  if (!prefixes.length) return true;
  const f = fullName.toLowerCase();
  return prefixes.some((p) => f === p || f.startsWith(`${p}/`));
}
