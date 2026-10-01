// Repository connection, release discovery and per-release evidence collection.
import { createHash } from "node:crypto";
import { and, eq } from "drizzle-orm";
import { withOrg } from "../db/client";
import {
  artifactHashes,
  artifacts,
  builds,
  checkRuns,
  discoveredRepositories,
  products,
  providerConnections,
  releases,
  repositories,
  sboms,
} from "../db/schema";
import { classifyCheck } from "../domain/checks";
import { parseRepoInput } from "../providers/github/provider";
import { parseRepoRef, providerMeta } from "../providers/registry";
import { webUrl } from "../providers/base";
import { ProviderError, type NormalizedAsset, type NormalizedRelease, type NormalizedRepository, type ProviderId, type RepoRef, type SourceProvider } from "../providers/types";
import { enqueue } from "../jobs/queue";
import { audit, captureEvidence, ServiceError, type Actor } from "./core";
import { importSbom, pickSbomAsset } from "./sbom";
import type { ConnectionLike } from "./source";
import { log } from "../log";
import { emitEvent } from "./events";
import { recordAttestation } from "./supply-chain";

export type ProviderFactory = (conn: ConnectionLike) => SourceProvider;

const HASH_DOWNLOAD_LIMIT = 50 * 1024 * 1024;
const SBOM_DOWNLOAD_LIMIT = 50 * 1024 * 1024;
// Public (unauthenticated) mode shares GitHub's 60 requests/hour budget, so the initial
// discovery is kept small; older releases can still be added by tag.
const SYNC_RELEASE_LIMIT = { public: 5, github_app: 30, token: 30, oauth: 30 } as const;

/** Evidence source labels per provider (GitHub keeps its historical names). */
export function evidenceSource(provider: string) {
  if (provider === "github")
    return { label: "GitHub", release: "github_release", run: "github_actions_run", check: "github_check_run", asset: "github_release_asset" };
  return { label: providerMeta(provider)?.label ?? provider, release: `${provider}_release`, run: `${provider}_ci_run`, check: `${provider}_status`, asset: `${provider}_release_asset` };
}

export async function connectRepository(
  actor: Actor,
  productId: string,
  repoInput: string,
  connectionId: string | null,
  factory: ProviderFactory,
) {
  // Resolve or create the connection (tenant scoped).
  const conn = await withOrg(actor.orgId, async (tx) => {
    const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, productId)).limit(1);
    if (!p) throw new ServiceError("Product not found.", "not_found");
    if (connectionId) {
      const [c] = await tx
        .select()
        .from(providerConnections)
        .where(and(eq(providerConnections.id, connectionId), eq(providerConnections.status, "active")))
        .limit(1);
      if (!c) throw new ServiceError("Connection not found.", "not_found");
      return c;
    }
    if (!parseRepoInput(repoInput)) throw new ServiceError("Enter a GitHub repository as owner/name or its github.com URL.");
    const [existing] = await tx
      .select()
      .from(providerConnections)
      .where(and(eq(providerConnections.provider, "github"), eq(providerConnections.mode, "public")))
      .limit(1);
    if (existing) return existing;
    const [created] = await tx
      .insert(providerConnections)
      .values({ organizationId: actor.orgId, provider: "github", mode: "public", displayName: "GitHub (public repositories)", createdBy: actor.userId })
      .returning();
    await audit(tx, actor, "integration.connected", "provider_connection", created.id, { provider: "github", mode: "public" });
    return created;
  });
  let ref: RepoRef | null;
  if (conn.mode === "token" || conn.mode === "oauth") {
    ref = parseRepoRef(conn.provider as ProviderId, repoInput, conn.baseUrl ?? "");
    if (!ref) throw new ServiceError(`Enter the repository as ${providerMeta(conn.provider)?.repoHint ?? "owner/name"} (on ${conn.baseUrl}).`);
  } else {
    ref = parseRepoInput(repoInput);
    if (!ref) throw new ServiceError("Enter a GitHub repository as owner/name or its github.com URL.");
  }
  const provider = factory(conn);
  let repo;
  try {
    repo = await provider.getRepository(ref);
  } catch (e) {
    if (e instanceof ProviderError && e.status === 404)
      throw new ServiceError(
        conn.mode === "public"
          ? "Repository not found. Public mode only reads public repositories; install the GitHub App for private ones."
          : conn.mode === "token" || conn.mode === "oauth"
            ? "Repository not found, or not visible to this connection."
            : "Repository not found or not included in the GitHub App installation.",
        "not_found",
      );
    if (e instanceof ProviderError) throw new ServiceError(e.message, "unavailable");
    throw e;
  }
  if (repo.isPrivate && conn.mode === "public") throw new ServiceError("Private repositories require the GitHub App connection.");
  return withOrg(actor.orgId, (tx) => attachRepository(tx, actor, productId, conn, repo));
}

type Tx = Parameters<Parameters<typeof withOrg>[1]>[0];

/**
 * Tracks a repository for a product (idempotent), queues the first sync, the managed
 * webhook when the connection maintains them, and marks it imported in discovery.
 */
export async function attachRepository(
  tx: Tx,
  actor: Actor,
  productId: string,
  conn: { id: string; mode: string; manageWebhooks?: boolean },
  repo: NormalizedRepository,
) {
  const [row] = await tx
    .insert(repositories)
    .values({
      organizationId: actor.orgId,
      productId,
      connectionId: conn.id,
      provider: repo.provider,
      externalId: repo.externalId,
      owner: repo.owner,
      name: repo.name,
      fullName: repo.fullName,
      defaultBranch: repo.defaultBranch,
      htmlUrl: webUrl(repo.htmlUrl),
      isPrivate: repo.isPrivate,
    })
    .onConflictDoUpdate({
      target: [repositories.productId, repositories.provider, repositories.externalId],
      set: { status: "active", connectionId: conn.id, fullName: repo.fullName, defaultBranch: repo.defaultBranch },
    })
    .returning();
  await audit(tx, actor, "repository.connected", "repository", row.id, { fullName: repo.fullName, mode: conn.mode });
  await enqueue(tx, actor.orgId, "repository.sync", { repositoryId: row.id }, { dedupeKey: `sync:${row.id}` });
  if ((conn.mode === "token" || conn.mode === "oauth") && conn.manageWebhooks !== false)
    await enqueue(tx, actor.orgId, "repository.webhook", { repositoryId: row.id }, { dedupeKey: `hook:${row.id}` });
  await tx
    .update(discoveredRepositories)
    .set({ status: "imported", repositoryId: row.id, decidedBy: actor.userId, decidedAt: new Date() })
    .where(and(eq(discoveredRepositories.connectionId, conn.id), eq(discoveredRepositories.externalId, repo.externalId)));
  return row;
}

async function loadRepo(orgId: string, repositoryId: string) {
  return withOrg(orgId, async (tx) => {
    const [r] = await tx
      .select({ repo: repositories, conn: providerConnections })
      .from(repositories)
      .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
      .where(eq(repositories.id, repositoryId))
      .limit(1);
    if (!r) throw new ServiceError("Repository not found.", "not_found");
    return r;
  });
}

/** Discovers releases from the provider and queues evidence collection for new ones. */
export async function syncRepository(actor: Actor, repositoryId: string, factory: ProviderFactory) {
  const { repo, conn } = await loadRepo(actor.orgId, repositoryId);
  const provider = factory(conn);
  let list: NormalizedRelease[];
  try {
    list = await provider.listReleases({ owner: repo.owner, name: repo.name }, SYNC_RELEASE_LIMIT[conn.mode]);
  } catch (e) {
    await withOrg(actor.orgId, (tx) =>
      tx.update(repositories).set({ syncError: e instanceof ProviderError || e instanceof ServiceError ? e.message.slice(0, 500) : "Sync failed (logged)" }).where(eq(repositories.id, repo.id)),
    );
    if ((conn.mode === "token" || conn.mode === "oauth") && e instanceof ProviderError && (e.status === 401 || e.status === 403))
      await withOrg(actor.orgId, (tx) => tx.update(providerConnections).set({ lastError: e.message.slice(0, 300) }).where(eq(providerConnections.id, conn.id)));
    throw e;
  }
  return withOrg(actor.orgId, async (tx) => {
    let discovered = 0;
    for (const r of list) {
      if (!r.tagName) continue;
      const inserted = await tx
        .insert(releases)
        .values({
          organizationId: actor.orgId,
          productId: repo.productId,
          repositoryId: repo.id,
          version: r.tagName.slice(0, 128),
          tagName: r.tagName,
          name: r.name,
          providerReleaseId: r.externalId,
          publishedAt: r.publishedAt,
          isPrerelease: r.isPrerelease,
          source: "provider",
          htmlUrl: webUrl(r.htmlUrl),
        })
        .onConflictDoNothing()
        .returning({ id: releases.id });
      if (inserted.length) {
        discovered++;
        await audit(tx, actor, "release.discovered", "release", inserted[0].id, { version: r.tagName, repository: repo.fullName });
        await emitEvent(tx, actor.orgId, "release.created", { releaseId: inserted[0].id, productId: repo.productId, version: r.tagName, source: "repository", repository: repo.fullName });
        await enqueue(tx, actor.orgId, "release.collect", { releaseId: inserted[0].id }, { dedupeKey: `collect:${inserted[0].id}` });
      }
    }
    await tx.update(repositories).set({ lastSyncedAt: new Date(), syncError: null }).where(eq(repositories.id, repo.id));
    await audit(tx, actor, "repository.synced", "repository", repo.id, { releasesSeen: list.length, discovered });
    return { seen: list.length, discovered };
  });
}

/** Creates a release by tag (e.g. from a webhook or manually) and queues collection. */
export async function registerRelease(
  actor: Actor,
  input: { productId: string; version: string; repositoryId?: string | null; tagName?: string | null; commitSha?: string | null },
) {
  const version = input.version.trim();
  if (!version || version.length > 128) throw new ServiceError("Version must be 1–128 characters.");
  if (input.commitSha && !/^[0-9a-f]{40}$/.test(input.commitSha)) throw new ServiceError("Commit SHA must be the full 40-character hex SHA.");
  return withOrg(actor.orgId, async (tx) => {
    if (input.repositoryId) {
      const [r] = await tx.select({ productId: repositories.productId }).from(repositories).where(eq(repositories.id, input.repositoryId));
      if (!r || r.productId !== input.productId) throw new ServiceError("Repository does not belong to this product.");
    }
    const [row] = await tx
      .insert(releases)
      .values({
        organizationId: actor.orgId,
        productId: input.productId,
        repositoryId: input.repositoryId ?? null,
        version,
        tagName: input.tagName?.trim() || (input.repositoryId ? version : null),
        commitSha: input.commitSha ?? null,
        source: input.repositoryId ? "provider" : "manual",
        createdBy: actor.userId,
        publishedAt: input.repositoryId ? null : new Date(),
      })
      .onConflictDoNothing()
      .returning();
    if (!row) throw new ServiceError(`Release ${version} already exists for this product.`, "conflict");
    await audit(tx, actor, "release.created", "release", row.id, { version, source: row.source });
    await emitEvent(tx, actor.orgId, "release.created", { releaseId: row.id, productId: row.productId, version, source: row.source });
    if (row.repositoryId) await enqueue(tx, actor.orgId, "release.collect", { releaseId: row.id }, { dedupeKey: `collect:${row.id}` });
    else if (row.commitSha)
      await captureEvidence(tx, actor, {
        productId: row.productId,
        releaseId: row.id,
        type: "SOURCE_SNAPSHOT",
        title: `Source ${version} @ ${row.commitSha.slice(0, 12)}`,
        source: "relaseal",
        sourceType: "manual_entry",
        externalId: row.commitSha,
        normalized: { tag: row.tagName, commit: row.commitSha, enteredBy: actor.userId },
        links: [{ entityType: "release", entityId: row.id }],
      });
    return row;
  });
}

async function sha256OfAsset(provider: SourceProvider, ref: { owner: string; name: string }, a: NormalizedAsset) {
  const bytes = await provider.downloadAsset(ref, a, HASH_DOWNLOAD_LIMIT);
  return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Collects evidence for one release from its repository: source snapshot, release
 * metadata, CI runs, check runs, artifacts (+ digests) and SBOM assets.
 */
export async function collectRelease(actor: Actor, releaseId: string, factory: ProviderFactory) {
  const ctx = await withOrg(actor.orgId, async (tx) => {
    const [rel] = await tx.select().from(releases).where(eq(releases.id, releaseId)).limit(1);
    if (!rel) throw new ServiceError("Release not found.", "not_found");
    if (!rel.repositoryId) return { rel, repo: null, conn: null };
    const [r] = await tx
      .select({ repo: repositories, conn: providerConnections })
      .from(repositories)
      .innerJoin(providerConnections, eq(providerConnections.id, repositories.connectionId))
      .where(eq(repositories.id, rel.repositoryId));
    return { rel, repo: r?.repo ?? null, conn: r?.conn ?? null };
  });
  const { rel, repo, conn } = ctx;
  if (!repo || !conn) return { collected: false };
  const provider = factory(conn);
  const ref = { owner: repo.owner, name: repo.name };
  const tag = rel.tagName ?? rel.version;

  const providerRelease = await provider.getReleaseByTag(ref, tag);
  const commit = await provider.getCommit(ref, tag);
  if (!commit) throw new ServiceError(`Tag ${tag} could not be resolved in ${repo.fullName}.`, "not_found");
  const [runs, checks] = await Promise.all([provider.listRunsForCommit(ref, commit.sha), provider.listChecksForCommit(ref, commit.sha)]);

  // Hash assets lacking a provider digest (bounded), and fetch SBOM assets.
  const computed = new Map<string, string>();
  const sbomFiles: { asset: NormalizedAsset; raw: string }[] = [];
  let budget = 100 * 1024 * 1024;
  const sbomAsset = pickSbomAsset(providerRelease?.assets ?? [], SBOM_DOWNLOAD_LIMIT);
  for (const a of providerRelease?.assets ?? []) {
    try {
      if (a === sbomAsset) {
        const bytes = await provider.downloadAsset(ref, a, SBOM_DOWNLOAD_LIMIT);
        sbomFiles.push({ asset: a, raw: new TextDecoder().decode(bytes) });
        if (!a.sha256) computed.set(a.externalId, createHash("sha256").update(bytes).digest("hex"));
      } else if (!a.sha256 && a.sizeBytes <= HASH_DOWNLOAD_LIMIT && budget - a.sizeBytes > 0) {
        budget -= a.sizeBytes;
        computed.set(a.externalId, await sha256OfAsset(provider, ref, a));
      }
    } catch (e) {
      log.warn("asset.download_failed", { releaseId, asset: a.name, error: e instanceof Error ? e.message : String(e) });
    }
  }

  await withOrg(actor.orgId, async (tx) => {
    await tx
      .update(releases)
      .set({
        commitSha: commit.sha,
        lastCollectedAt: new Date(),
        ...(providerRelease
          ? { name: providerRelease.name, publishedAt: providerRelease.publishedAt ?? rel.publishedAt, htmlUrl: webUrl(providerRelease.htmlUrl), providerReleaseId: providerRelease.externalId, isPrerelease: providerRelease.isPrerelease }
          : {}),
      })
      .where(eq(releases.id, rel.id));
    const src = evidenceSource(conn.provider);
    const base = { productId: rel.productId, releaseId: rel.id, source: conn.provider };
    await captureEvidence(tx, actor, {
      ...base,
      type: "SOURCE_SNAPSHOT",
      title: `Tag ${tag} → ${commit.sha.slice(0, 12)}`,
      sourceType: "git_commit",
      externalId: commit.sha,
      sourceUrl: webUrl(commit.htmlUrl),
      sourceTimestamp: commit.authoredAt,
      normalized: { repository: repo.fullName, tag, commit: commit.sha, message: commit.message.split("\n")[0], author: commit.authorName, authoredAt: commit.authoredAt?.toISOString() ?? null },
    });
    if (providerRelease)
      await captureEvidence(tx, actor, {
        ...base,
        type: "RELEASE_METADATA",
        title: `${src.label} release ${providerRelease.name ?? tag}`,
        sourceType: src.release,
        externalId: providerRelease.externalId,
        sourceUrl: webUrl(providerRelease.htmlUrl),
        sourceTimestamp: providerRelease.publishedAt,
        normalized: {
          tag: providerRelease.tagName,
          name: providerRelease.name,
          publishedAt: providerRelease.publishedAt?.toISOString() ?? null,
          prerelease: providerRelease.isPrerelease,
          notesSha256: createHash("sha256").update(providerRelease.notes).digest("hex"),
          assets: providerRelease.assets.map((a) => a.name).sort(),
        },
      });

    for (const run of runs) {
      const [b] = await tx
        .insert(builds)
        .values({ organizationId: actor.orgId, releaseId: rel.id, provider: conn.provider, externalId: run.externalId, name: run.name, runNumber: run.runNumber, event: run.event, status: run.status, conclusion: run.conclusion, headSha: run.headSha, htmlUrl: webUrl(run.htmlUrl), startedAt: run.startedAt, completedAt: run.completedAt })
        .onConflictDoUpdate({ target: [builds.releaseId, builds.provider, builds.externalId], set: { status: run.status, conclusion: run.conclusion, completedAt: run.completedAt } })
        .returning({ id: builds.id });
      if (run.status === "completed")
        await captureEvidence(tx, actor, {
          ...base,
          type: "CI_RUN",
          title: `${run.name} #${run.runNumber ?? run.externalId} — ${run.conclusion ?? run.status}`,
          sourceType: src.run,
          externalId: run.externalId,
          sourceUrl: webUrl(run.htmlUrl),
          sourceTimestamp: run.completedAt,
          normalized: { workflow: run.name, runNumber: run.runNumber, event: run.event, conclusion: run.conclusion, headSha: run.headSha },
          links: [{ entityType: "build", entityId: b.id }],
        });
    }

    for (const c of checks) {
      const category = classifyCheck(c.name, c.appName);
      const [row] = await tx
        .insert(checkRuns)
        .values({ organizationId: actor.orgId, releaseId: rel.id, provider: conn.provider, externalId: c.externalId, name: c.name, appName: c.appName, category, status: c.status, conclusion: c.conclusion, htmlUrl: webUrl(c.htmlUrl), completedAt: c.completedAt })
        .onConflictDoUpdate({ target: [checkRuns.releaseId, checkRuns.provider, checkRuns.externalId], set: { status: c.status, conclusion: c.conclusion, completedAt: c.completedAt } })
        .returning({ id: checkRuns.id });
      if (c.status === "completed")
        await captureEvidence(tx, actor, {
          ...base,
          type: "CHECK_RUN",
          title: `${c.name} — ${c.conclusion ?? c.status}`,
          sourceType: src.check,
          externalId: c.externalId,
          sourceUrl: webUrl(c.htmlUrl),
          sourceTimestamp: c.completedAt,
          normalized: { name: c.name, app: c.appName, category, conclusion: c.conclusion, headSha: commit.sha },
          links: [{ entityType: "check_run", entityId: row.id }],
        });
    }

    for (const a of providerRelease?.assets ?? []) {
      const [art] = await tx
        .insert(artifacts)
        .values({ organizationId: actor.orgId, releaseId: rel.id, provider: conn.provider, externalId: a.externalId, name: a.name, kind: "release_asset", contentType: a.contentType, sizeBytes: a.sizeBytes, downloadUrl: webUrl(a.downloadUrl) })
        .onConflictDoUpdate({ target: [artifacts.releaseId, artifacts.provider, artifacts.externalId], set: { sizeBytes: a.sizeBytes, name: a.name } })
        .returning({ id: artifacts.id });
      const hashes: { value: string; source: "provider_reported" | "computed" }[] = [];
      if (a.sha256) hashes.push({ value: a.sha256, source: "provider_reported" });
      const comp = computed.get(a.externalId);
      if (comp) hashes.push({ value: comp, source: "computed" });
      for (const h of hashes)
        await tx.insert(artifactHashes).values({ organizationId: actor.orgId, artifactId: art.id, algorithm: "sha256", value: h.value, source: h.source }).onConflictDoNothing();
      await captureEvidence(tx, actor, {
        ...base,
        type: "ARTIFACT",
        title: `Artifact ${a.name}`,
        sourceType: src.asset,
        externalId: a.externalId,
        sourceUrl: webUrl(a.downloadUrl),
        normalized: { name: a.name, sizeBytes: a.sizeBytes, sha256: hashes[0]?.value ?? null, digestSource: hashes[0]?.source ?? null },
        links: [{ entityType: "artifact", entityId: art.id }],
      });
    }
    await audit(tx, actor, "release.evidence_collected", "release", rel.id, { runs: runs.length, checks: checks.length, assets: providerRelease?.assets.length ?? 0, sbomAssets: sbomFiles.length });
  });

  for (const f of sbomFiles) {
    try {
      const exists = await withOrg(actor.orgId, async (tx) =>
        (await tx.select({ id: sboms.id }).from(sboms).where(and(eq(sboms.releaseId, rel.id), eq(sboms.rawSha256, createHash("sha256").update(f.raw).digest("hex"))))).length > 0,
      );
      if (!exists) await importSbom(actor, rel.id, f.raw, { source: "release_asset", sourceRef: f.asset.name, sourceUrl: webUrl(f.asset.downloadUrl), provider: conn.provider });
    } catch (e) {
      log.warn("sbom.asset_import_failed", { releaseId, asset: f.asset.name, error: e instanceof Error ? e.message : String(e) });
    }
  }
  // Platform-held attestations (GitHub artifact attestations) for the release assets.
  let attestations = 0;
  if (provider.listAttestations && providerRelease) {
    const digests = [...new Set(providerRelease.assets.map((a) => a.sha256 ?? computed.get(a.externalId) ?? null).filter((d): d is string => !!d))].slice(0, 10);
    const seen = new Set<string>();
    for (const d of digests) {
      try {
        for (const b of await provider.listAttestations(ref, d)) {
          const key = createHash("sha256").update(JSON.stringify(b)).digest("hex");
          if (seen.has(key) || seen.size >= 20) continue;
          seen.add(key);
          const r = await recordAttestation(actor, rel.id, b, "provider");
          if (!r.duplicate) attestations++;
        }
      } catch (e) {
        log.warn("attestations.collect_failed", { releaseId, error: e instanceof Error ? e.message : String(e) });
      }
    }
  }
  return { collected: true, runs: runs.length, checks: checks.length, assets: providerRelease?.assets.length ?? 0, sboms: sbomFiles.length, attestations };
}
