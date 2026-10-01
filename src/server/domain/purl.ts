// Minimal Package URL (purl-spec) parsing for identity and ecosystem mapping.
export interface Purl {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
}

export function parsePurl(input: string): Purl | null {
  if (typeof input !== "string" || !input.startsWith("pkg:") || input.length > 2048) return null;
  let rest = input.slice(4).replace(/^\/+/, "");
  const hash = rest.indexOf("#");
  if (hash >= 0) rest = rest.slice(0, hash);
  const q = rest.indexOf("?");
  if (q >= 0) rest = rest.slice(0, q);
  let version: string | undefined;
  const at = rest.lastIndexOf("@");
  // '@' may also start an npm scope (encoded as %40, but tolerate raw '@' after '/').
  if (at > 0 && rest[at - 1] !== "/") {
    version = safeDecode(rest.slice(at + 1));
    rest = rest.slice(0, at);
  }
  const parts = rest.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  const type = parts.shift()!.toLowerCase();
  const name = safeDecode(parts.pop()!);
  const namespace = parts.length ? parts.map(safeDecode).join("/") : undefined;
  if (!/^[a-z][a-z0-9.+-]*$/.test(type) || !name) return null;
  return { type, namespace, name, version: version || undefined };
}

function safeDecode(s: string) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Version-less identity key, used to match "the same package" across releases. */
export function componentIdentity(p: { type: string; namespace?: string | null; name: string }) {
  const ns = p.namespace ? `${p.namespace.toLowerCase()}/` : "";
  const name = ["npm", "pypi", "github", "golang"].includes(p.type) ? p.name.toLowerCase() : p.name;
  const n = p.type === "pypi" ? name.replace(/[-_.]+/g, "-") : name;
  return `${p.type}:${ns}${n}`;
}

/** OSV ecosystem names for purl types we can query. */
export const OSV_ECOSYSTEMS: Record<string, string> = {
  npm: "npm",
  pypi: "PyPI",
  maven: "Maven",
  golang: "Go",
  cargo: "crates.io",
  nuget: "NuGet",
  gem: "RubyGems",
  composer: "Packagist",
  hex: "Hex",
  pub: "Pub",
  swift: "SwiftURL",
  cocoapods: "CocoaPods",
  deb: "Debian",
  apk: "Alpine",
  rpm: "Red Hat",
};
