// Supply-chain evidence for a release: artifacts and OCI images registered from CI,
// and Sigstore signatures / in-toto (SLSA) attestations verified by Relaseal and
// matched against the release commit and artifact digests.
import "server-only";
import { createHash } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { withOrg } from "../db/client";
import { artifactAttestations, artifactHashes, artifacts, releases, repositories } from "../db/schema";
import { BundleFormatError, matchClaims, readClaims, unwrapBundle } from "../supplychain/attestation";
import { verifyBundle } from "../supplychain/verify";
import { parseImageRef, RegistryClient } from "../supplychain/oci";
import { createSafeFetch } from "../net/safe";
import { ProviderError } from "../providers/types";
import { audit, captureEvidence, ServiceError, type Actor } from "./core";
import { log } from "../log";

const HEX = { sha256: /^[0-9a-f]{64}$/, sha512: /^[0-9a-f]{128}$/ };

export interface ArtifactInput {
  name: string;
  kind?: "file" | "oci_image";
  sha256?: string | null;
  sha512?: string | null;
  sizeBytes?: number | null;
  uri?: string | null;
}

/** Registers artifacts built by CI (files or images) with their digests. Idempotent by name. */
export async function registerArtifacts(actor: Actor, releaseId: string, items: ArtifactInput[]) {
  if (!Array.isArray(items) || !items.length) throw new ServiceError("Send at least one artifact.");
  if (items.length > 200) throw new ServiceError("At most 200 artifacts per request.");
  const clean = items.map((i) => {
    const name = String(i.name ?? "").trim().slice(0, 300);
    const sha256 = (i.sha256 ?? "").toLowerCase().replace(/^sha256:/, "") || null;
    const sha512 = (i.sha512 ?? "").toLowerCase().replace(/^sha512:/, "") || null;
    if (!name) throw new ServiceError("Every artifact needs a name.");
    if (!sha256 && !sha512) throw new ServiceError(`${name}: send sha256 (or sha512).`);
    if ((sha256 && !HEX.sha256.test(sha256)) || (sha512 && !HEX.sha512.test(sha512))) throw new ServiceError(`${name}: digest must be lowercase hex.`);
    return { name, kind: i.kind === "oci_image" ? ("oci_image" as const) : ("ci_file" as const), sha256, sha512, sizeBytes: Number.isSafeInteger(i.sizeBytes) ? Number(i.sizeBytes) : null, uri: i.uri && /^(https?|oci):\/\//.test(i.uri) ? i.uri.slice(0, 2000) : null };
  });
  return withOrg(actor.orgId, async (tx) => {
    const [rel] = await tx.select().from(releases).where(eq(releases.id, releaseId));
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    const out: { id: string; name: string }[] = [];
    for (const a of clean) {
      const [art] = await tx
        .insert(artifacts)
        .values({ organizationId: actor.orgId, releaseId, provider: "ci", externalId: a.name, name: a.name, kind: a.kind, sizeBytes: a.sizeBytes, downloadUrl: a.uri?.startsWith("http") ? a.uri : null })
        .onConflictDoUpdate({ target: [artifacts.releaseId, artifacts.provider, artifacts.externalId], set: { sizeBytes: a.sizeBytes, kind: a.kind } })
        .returning({ id: artifacts.id });
      for (const [algorithm, value] of [["sha256", a.sha256], ["sha512", a.sha512]] as const)
        if (value) await tx.insert(artifactHashes).values({ organizationId: actor.orgId, artifactId: art.id, algorithm, value, source: "user_supplied" }).onConflictDoNothing();
      await captureEvidence(tx, actor, {
        productId: rel.productId,
        releaseId,
        type: "ARTIFACT",
        title: `${a.kind === "oci_image" ? "Image" : "Artifact"} ${a.name}`,
        source: "ci",
        sourceType: a.kind === "oci_image" ? "oci_image_digest" : "ci_artifact_digest",
        externalId: a.name,
        sourceUrl: a.uri?.startsWith("http") ? a.uri : null,
        normalized: { name: a.name, kind: a.kind, sha256: a.sha256, sha512: a.sha512, sizeBytes: a.sizeBytes, uri: a.uri, digestSource: "user_supplied" },
        links: [{ entityType: "artifact", entityId: art.id }],
      });
      out.push({ id: art.id, name: a.name });
    }
    await audit(tx, actor, "release.artifacts_registered", "release", releaseId, { count: out.length });
    return out;
  });
}

/** Verifies a Sigstore bundle, matches it to the release, stores it and records evidence. */
export async function recordAttestation(actor: Actor, releaseId: string, input: unknown, origin: "api" | "registry" | "upload" | "provider", verifier: typeof verifyBundle = verifyBundle) {
  let bundle: Record<string, unknown>;
  let claims;
  try {
    bundle = unwrapBundle(input);
    claims = readClaims(bundle);
  } catch (e) {
    if (e instanceof BundleFormatError) throw new ServiceError(e.message);
    throw e;
  }
  const raw = JSON.stringify(bundle);
  if (raw.length > 2 * 1024 * 1024) throw new ServiceError("The bundle is larger than 2 MB.");
  const bundleSha256 = createHash("sha256").update(raw).digest("hex");
  const ctx = await withOrg(actor.orgId, async (tx) => {
    const [rel] = await tx.select().from(releases).where(eq(releases.id, releaseId));
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    const [existing] = await tx.select().from(artifactAttestations).where(and(eq(artifactAttestations.releaseId, releaseId), eq(artifactAttestations.bundleSha256, bundleSha256)));
    const [repo] = rel.repositoryId ? await tx.select({ htmlUrl: repositories.htmlUrl }).from(repositories).where(eq(repositories.id, rel.repositoryId)) : [];
    const hashes = await tx
      .select({ artifactId: artifactHashes.artifactId, algorithm: artifactHashes.algorithm, value: artifactHashes.value })
      .from(artifactHashes)
      .innerJoin(artifacts, eq(artifacts.id, artifactHashes.artifactId))
      .where(eq(artifacts.releaseId, releaseId));
    return { rel, existing, repoUrl: repo?.htmlUrl ?? null, hashes };
  });
  if (ctx.existing) return { ...ctx.existing, duplicate: true };

  const v = await verifier(bundle);
  const digests = ctx.hashes.map((h) => (h.algorithm === "sha512" ? { sha512: h.value } : { sha256: h.value }));
  const match = matchClaims(claims, { commitSha: ctx.rel.commitSha, repositoryUrl: ctx.repoUrl, artifactDigests: digests });
  const artifactId =
    ctx.hashes.find((h) => claims.subjects.some((s) => s.digest[h.algorithm] === h.value))?.artifactId ?? null;

  return withOrg(actor.orgId, async (tx) => {
    const [row] = await tx
      .insert(artifactAttestations)
      .values({
        organizationId: actor.orgId,
        releaseId,
        artifactId,
        kind: claims.kind,
        predicateType: claims.predicateType,
        subjects: claims.subjects.slice(0, 500),
        verified: v.verified,
        verificationError: v.error,
        signerIdentity: v.identity,
        signerIssuer: v.issuer,
        builderId: claims.builderId,
        sourceRepository: claims.sourceRepository,
        sourceCommit: claims.sourceCommit,
        commitMatches: match.commitMatches,
        subjectMatches: match.subjectMatches,
        bundleSha256,
        bundle,
        origin,
        createdBy: actor.userId,
      })
      .onConflictDoNothing()
      .returning();
    if (!row) {
      const [again] = await tx.select().from(artifactAttestations).where(and(eq(artifactAttestations.releaseId, releaseId), eq(artifactAttestations.bundleSha256, bundleSha256)));
      return { ...again, duplicate: true };
    }
    const what = claims.kind === "provenance" ? "SLSA provenance" : claims.kind === "signature" ? "Signature" : "Attestation";
    const status = v.verified ? "verified" : "NOT verified";
    const commit = claims.sourceCommit ? `, built from ${claims.sourceCommit.slice(0, 12)}${match.commitMatches === true ? " (release commit)" : match.commitMatches === false ? " (DIFFERENT commit)" : ""}` : "";
    await captureEvidence(tx, actor, {
      productId: ctx.rel.productId,
      releaseId,
      type: claims.kind === "provenance" ? "PROVENANCE" : "SIGNATURE",
      title: `${what} — ${status}${commit}`,
      source: origin === "provider" ? "github" : origin,
      sourceType: claims.predicateType ? `in-toto:${claims.predicateType}` : "sigstore_message_signature",
      externalId: `bundle:${bundleSha256}`,
      normalized: {
        verified: v.verified,
        verificationError: v.error,
        signerIdentity: v.identity,
        signerIssuer: v.issuer,
        predicateType: claims.predicateType,
        builderId: claims.builderId,
        sourceRepository: claims.sourceRepository,
        sourceRef: claims.sourceRef,
        sourceCommit: claims.sourceCommit,
        commitMatches: match.commitMatches,
        repositoryMatches: match.repositoryMatches,
        subjectMatches: match.subjectMatches,
        subjects: claims.subjects.slice(0, 50).map((s) => ({ name: s.name, sha256: s.digest.sha256 ?? null, sha512: s.digest.sha512 ?? null })),
        bundleSha256,
      },
      links: artifactId ? [{ entityType: "artifact", entityId: artifactId }] : [],
    });
    await audit(tx, actor, "release.attestation_recorded", "release", releaseId, { kind: claims.kind, verified: v.verified, commitMatches: match.commitMatches, bundleSha256 });
    return { ...row, duplicate: false };
  });
}

/**
 * Registers an OCI image by reference: resolves its digest in the registry (public images
 * or with basic credentials), records it as an artifact, and verifies any Sigstore bundles
 * attached as OCI referrers. Legacy cosign signatures are reported as present.
 */
export async function registerImage(actor: Actor, releaseId: string, reference: string, credentials?: { username: string; password: string } | null) {
  const ref = parseImageRef(reference);
  if (!ref) throw new ServiceError("Enter an image reference such as ghcr.io/acme/agent:1.4.0.");
  const basic = credentials ? Buffer.from(`${credentials.username}:${credentials.password}`).toString("base64") : null;
  const client = new RegistryClient(ref, createSafeFetch(), basic);
  let digest: string;
  try {
    digest = (await client.resolve()).digest;
  } catch (e) {
    if (e instanceof ProviderError) throw new ServiceError(e.message, e.status === 404 ? "not_found" : "unavailable");
    throw e;
  }
  const name = `${ref.registry === "registry-1.docker.io" ? "docker.io" : ref.registry}/${ref.repository}${ref.tag ? `:${ref.tag}` : ""}`;
  await registerArtifacts(actor, releaseId, [{ name, kind: "oci_image", sha256: digest.slice(7), uri: `oci://${name}@${digest}` }]);
  const results = [];
  try {
    for (const b of await client.sigstoreBundles(digest)) results.push(await recordAttestation(actor, releaseId, b, "registry"));
  } catch (e) {
    log.warn("oci.referrers_failed", { image: name, error: e instanceof Error ? e.message : String(e) });
  }
  const legacy = await client.legacyCosign(digest).catch(() => ({ signature: false, attestation: false }));
  return {
    image: name,
    digest,
    attestations: results.map((r) => ({ kind: r.kind, verified: r.verified, commitMatches: r.commitMatches })),
    legacyCosignSignature: legacy.signature,
    legacyCosignAttestation: legacy.attestation,
  };
}
