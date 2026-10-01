// Minimal OCI distribution client: resolve an image reference to its digest and find
// Sigstore bundles attached as OCI 1.1 referrers (cosign --new-bundle-format, GitHub
// artifact attestations pushed to the registry), plus legacy cosign tags. Anonymous
// pull tokens; requests through the SSRF-safe fetch.
import { createHash } from "node:crypto";
import { ProviderError } from "../providers/types";
import { networkCall, readCapped, type Fetch } from "../providers/github/provider";

export interface ImageRef {
  registry: string;
  repository: string;
  tag: string | null;
  digest: string | null;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;
const MANIFEST_TYPES = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.docker.distribution.manifest.v2+json",
].join(", ");
export const SIGSTORE_BUNDLE_TYPES = ["application/vnd.dev.sigstore.bundle.v0.3+json", "application/vnd.dev.sigstore.bundle+json;version=0.3"];

/** Parses docker-style references: nginx, ghcr.io/org/app:1.2, registry:5000/a/b@sha256:… */
export function parseImageRef(raw: string): ImageRef | null {
  const t = raw.trim();
  if (!t || t.length > 500 || /\s/.test(t)) return null;
  let rest = t;
  let digest: string | null = null;
  const at = rest.indexOf("@");
  if (at >= 0) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
    if (!DIGEST.test(digest)) return null;
  }
  let tag: string | null = null;
  const lastSlash = rest.lastIndexOf("/");
  const colon = rest.lastIndexOf(":");
  if (colon > lastSlash) {
    tag = rest.slice(colon + 1);
    rest = rest.slice(0, colon);
    if (!/^[\w][\w.-]{0,127}$/.test(tag)) return null;
  }
  const parts = rest.split("/");
  let registry = "registry-1.docker.io";
  if (parts.length > 1 && (parts[0].includes(".") || parts[0].includes(":") || parts[0] === "localhost")) registry = parts.shift()!;
  if (registry === "docker.io" || registry === "index.docker.io") registry = "registry-1.docker.io";
  if (!/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::\d{1,5})?$/i.test(registry)) return null;
  let repository = parts.join("/");
  if (registry === "registry-1.docker.io" && !repository.includes("/")) repository = `library/${repository}`;
  if (!/^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/.test(repository)) return null;
  if (!tag && !digest) tag = "latest";
  return { registry, repository, tag, digest };
}

export class RegistryClient {
  private token: string | null = null;
  constructor(
    private readonly ref: ImageRef,
    private readonly fetchImpl: Fetch,
    private readonly basicAuth: string | null = null,
  ) {}

  private url(path: string) {
    return `https://${this.ref.registry}/v2/${this.ref.repository}${path}`;
  }

  private async authenticate(challenge: string) {
    const m = /^Bearer\s+(.*)$/i.exec(challenge);
    if (!m) throw new ProviderError("The registry requires credentials.", 401);
    const params = Object.fromEntries([...m[1].matchAll(/(\w+)="([^"]*)"/g)].map((x) => [x[1], x[2]]));
    if (!params.realm || !/^https:\/\//.test(params.realm)) throw new ProviderError("Unsupported registry authentication.", 401);
    const u = new URL(params.realm);
    if (params.service) u.searchParams.set("service", params.service);
    u.searchParams.set("scope", `repository:${this.ref.repository}:pull`);
    const res = await networkCall("Registry auth", () =>
      this.fetchImpl(u, { headers: { "User-Agent": "Relaseal", ...(this.basicAuth ? { Authorization: `Basic ${this.basicAuth}` } : {}) }, signal: AbortSignal.timeout(15000), redirect: "manual" }),
    );
    if (!res.ok) throw new ProviderError(`The registry refused access (${res.status}). Private images need credentials; upload their bundles from CI instead.`, res.status);
    const body = (await res.json()) as { token?: string; access_token?: string };
    this.token = body.token ?? body.access_token ?? null;
  }

  private async get(url: string, accept: string, method = "GET"): Promise<Response> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await networkCall("Registry", () =>
        this.fetchImpl(url, {
          method,
          headers: { Accept: accept, "User-Agent": "Relaseal", ...(this.token ? { Authorization: `Bearer ${this.token}` } : this.basicAuth ? { Authorization: `Basic ${this.basicAuth}` } : {}) },
          signal: AbortSignal.timeout(20000),
          redirect: "manual",
        }),
      );
      if (res.status === 401 && attempt === 0) {
        await this.authenticate(res.headers.get("www-authenticate") ?? "");
        continue;
      }
      return res;
    }
    throw new ProviderError("Registry authentication failed.", 401);
  }

  /** Resolves the reference to its manifest digest. */
  async resolve(): Promise<{ digest: string; mediaType: string | null }> {
    const reference = this.ref.digest ?? this.ref.tag!;
    const res = await this.get(this.url(`/manifests/${reference}`), MANIFEST_TYPES);
    if (res.status === 404) throw new ProviderError(`Image ${this.ref.repository}:${reference} was not found.`, 404);
    if (!res.ok) throw new ProviderError(`Registry error ${res.status}.`, res.status, res.status >= 500);
    const body = await readCapped(res, 4 * 1024 * 1024);
    const computed = `sha256:${createHash("sha256").update(body).digest("hex")}`;
    const header = res.headers.get("docker-content-digest");
    if (this.ref.digest && computed !== this.ref.digest) throw new ProviderError("The registry returned a manifest that does not match the requested digest.");
    return { digest: this.ref.digest ?? (header && DIGEST.test(header) ? header : computed), mediaType: res.headers.get("content-type") };
  }

  /** Sigstore bundles attached to a digest (referrers API, then the referrers tag fallback). */
  async sigstoreBundles(digest: string, max = 10): Promise<Record<string, unknown>[]> {
    type Index = { manifests?: { digest: string; artifactType?: string; mediaType?: string }[] };
    let index: Index | null = null as Index | null;
    const res = await this.get(this.url(`/referrers/${digest}`), "application/vnd.oci.image.index.v1+json");
    if (res.ok) index = (await res.json()) as typeof index;
    else {
      const tag = await this.get(this.url(`/manifests/${digest.replace(":", "-")}`), "application/vnd.oci.image.index.v1+json");
      if (tag.ok) index = (await tag.json()) as typeof index;
    }
    const refs = (index?.manifests ?? []).filter((m) => m.artifactType && SIGSTORE_BUNDLE_TYPES.includes(m.artifactType)).slice(0, max);
    const out: Record<string, unknown>[] = [];
    for (const r of refs) {
      if (!DIGEST.test(r.digest)) continue;
      const m = await this.get(this.url(`/manifests/${r.digest}`), "application/vnd.oci.image.manifest.v1+json");
      if (!m.ok) continue;
      const manifest = (await m.json()) as { layers?: { digest: string; mediaType: string; size?: number }[] };
      const layer = (manifest.layers ?? []).find((l) => DIGEST.test(l.digest) && (l.size ?? 0) <= 2 * 1024 * 1024);
      if (!layer) continue;
      const blob = await this.get(this.url(`/blobs/${layer.digest}`), "*/*");
      // Blob downloads often redirect to storage; follow once without credentials.
      let body: Response = blob;
      if (blob.status >= 300 && blob.status < 400 && blob.headers.get("location")) {
        const loc = new URL(blob.headers.get("location")!, this.url("/"));
        if (loc.protocol !== "https:") continue;
        body = await networkCall("Registry storage", () => this.fetchImpl(loc, { headers: { "User-Agent": "Relaseal" }, signal: AbortSignal.timeout(20000), redirect: "manual" }));
      }
      if (!body.ok) continue;
      const bytes = await readCapped(body, 2 * 1024 * 1024);
      if (`sha256:${createHash("sha256").update(bytes).digest("hex")}` !== layer.digest) continue;
      try {
        out.push(JSON.parse(Buffer.from(bytes).toString("utf8")));
      } catch {
        /* not JSON */
      }
    }
    return out;
  }

  /** Legacy cosign signature/attestation tags (sha256-<hex>.sig / .att). */
  async legacyCosign(digest: string): Promise<{ signature: boolean; attestation: boolean }> {
    const base = digest.replace(":", "-");
    const exists = async (tag: string) => (await this.get(this.url(`/manifests/${tag}`), MANIFEST_TYPES, "HEAD")).ok;
    return { signature: await exists(`${base}.sig`), attestation: await exists(`${base}.att`) };
  }
}
