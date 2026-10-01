// Sigstore bundles (v0.1–v0.3): what they claim. Pure parsing and matching against a
// release; cryptographic verification is in ./verify.ts.

export interface Subject {
  name: string;
  digest: Record<string, string>;
}

export interface BundleClaims {
  kind: "signature" | "provenance" | "attestation";
  predicateType: string | null;
  subjects: Subject[];
  /** For message signatures: the signed artifact digest. */
  messageDigest: { algorithm: string; hex: string } | null;
  builderId: string | null;
  sourceRepository: string | null;
  sourceRef: string | null;
  sourceCommit: string | null;
  workflowPath: string | null;
}

export class BundleFormatError extends Error {}

type J = Record<string, unknown>;
const o = (v: unknown): J => (v && typeof v === "object" && !Array.isArray(v) ? (v as J) : {});
const a = (v: unknown): J[] => (Array.isArray(v) ? (v as J[]) : []);
const s = (v: unknown) => (typeof v === "string" && v ? v : null);

export const SLSA_PROVENANCE = /^https:\/\/slsa\.dev\/provenance\/v(0\.2|1)$/;

/** Accepts a bundle object, or a wrapper with a `bundle` field (npm / GitHub attestation APIs). */
export function unwrapBundle(input: unknown): J {
  const v = o(input);
  const b = typeof v.mediaType === "string" ? v : o(v.bundle);
  if (typeof b.mediaType !== "string" || !b.mediaType.startsWith("application/vnd.dev.sigstore.bundle"))
    throw new BundleFormatError("Not a Sigstore bundle (expected mediaType application/vnd.dev.sigstore.bundle…). Use cosign --bundle / --new-bundle-format, or gh attestation download.");
  return b;
}

function repoFromUri(uri: string | null) {
  if (!uri) return null;
  const m = /^(?:git\+)?(https:\/\/[^@#]+?)(?:\.git)?(?:@.*)?$/.exec(uri);
  return m ? m[1] : uri;
}

export function readClaims(bundle: J): BundleClaims {
  const env = o(bundle.dsseEnvelope);
  if (s(env.payload)) {
    let st: J;
    try {
      st = JSON.parse(Buffer.from(String(env.payload), "base64").toString("utf8"));
    } catch {
      throw new BundleFormatError("The DSSE payload is not a JSON in-toto statement.");
    }
    const predicateType = s(st.predicateType);
    const subjects = a(st.subject).map((x) => ({ name: s(x.name) ?? "", digest: Object.fromEntries(Object.entries(o(x.digest)).filter(([, v]) => typeof v === "string").map(([k, v]) => [k.toLowerCase(), String(v).toLowerCase()])) }));
    const pred = o(st.predicate);
    let builderId: string | null = null;
    let sourceRepository: string | null = null;
    let sourceRef: string | null = null;
    let sourceCommit: string | null = null;
    let workflowPath: string | null = null;
    if (predicateType === "https://slsa.dev/provenance/v1") {
      const bd = o(pred.buildDefinition);
      builderId = s(o(o(pred.runDetails).builder).id);
      const wf = o(o(bd.externalParameters).workflow);
      sourceRepository = s(wf.repository);
      sourceRef = s(wf.ref);
      workflowPath = s(wf.path);
      const dep = a(bd.resolvedDependencies).find((d) => s(o(d.digest).gitCommit) || /^git\+/.test(s(d.uri) ?? ""));
      if (dep) {
        sourceCommit = s(o(dep.digest).gitCommit) ?? s(o(dep.digest).sha1);
        sourceRepository ??= repoFromUri(s(dep.uri));
        sourceRef ??= (s(dep.uri) ?? "").split("@")[1] ?? null;
      }
    } else if (predicateType === "https://slsa.dev/provenance/v0.2") {
      builderId = s(o(pred.builder).id);
      const mat = a(pred.materials).find((m) => s(o(m.digest).sha1));
      sourceCommit = mat ? s(o(mat.digest).sha1) : null;
      sourceRepository = repoFromUri(mat ? s(mat.uri) : null);
    }
    if (sourceCommit && !/^[0-9a-f]{40}$/.test(sourceCommit)) sourceCommit = null;
    return {
      kind: predicateType && SLSA_PROVENANCE.test(predicateType) ? "provenance" : "attestation",
      predicateType,
      subjects,
      messageDigest: null,
      builderId,
      sourceRepository: sourceRepository ? repoFromUri(sourceRepository) : null,
      sourceRef,
      sourceCommit,
      workflowPath,
    };
  }
  const ms = o(bundle.messageSignature);
  const md = o(ms.messageDigest);
  if (s(ms.signature)) {
    const hex = s(md.digest) ? Buffer.from(String(md.digest), "base64").toString("hex") : null;
    const algorithm = (s(md.algorithm) ?? "SHA2_256").toLowerCase().replace("sha2_", "sha").replace("sha3_", "sha3-");
    return {
      kind: "signature",
      predicateType: null,
      subjects: hex ? [{ name: "", digest: { [algorithm]: hex } }] : [],
      messageDigest: hex ? { algorithm, hex } : null,
      builderId: null,
      sourceRepository: null,
      sourceRef: null,
      sourceCommit: null,
      workflowPath: null,
    };
  }
  throw new BundleFormatError("The bundle has neither a DSSE envelope nor a message signature.");
}

export interface MatchInput {
  commitSha: string | null;
  repositoryUrl: string | null;
  /** Artifact digests of the release, lowercase hex keyed by algorithm. */
  artifactDigests: { sha256?: string | null; sha512?: string | null }[];
}

/** How the claims relate to the release: same commit? covers one of its artifacts? */
export function matchClaims(c: BundleClaims, r: MatchInput) {
  const commitMatches = c.sourceCommit && r.commitSha ? c.sourceCommit === r.commitSha : null;
  const norm = (u: string | null) => (u ? u.toLowerCase().replace(/\.git$/, "").replace(/\/+$/, "") : null);
  const repositoryMatches = c.sourceRepository && r.repositoryUrl ? norm(c.sourceRepository) === norm(r.repositoryUrl) : null;
  const subjectMatches = c.subjects.length && r.artifactDigests.length
    ? c.subjects.some((sub) => r.artifactDigests.some((d) => (sub.digest.sha256 && d.sha256 === sub.digest.sha256) || (sub.digest.sha512 && d.sha512 === sub.digest.sha512)))
    : null;
  return { commitMatches, repositoryMatches, subjectMatches };
}
