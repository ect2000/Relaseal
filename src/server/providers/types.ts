// Provider contracts. The core domain only ever sees these normalized shapes; no
// GitHub/GitLab/Bitbucket object crosses this boundary. Each implementation must pass
// tests/unit/provider-contract.test.ts.

export type ProviderId = "github" | "gitlab" | "bitbucket" | "bitbucket_dc" | "azure_devops" | "gitea";

export interface RepoRef {
  owner: string;
  name: string;
}

export interface NormalizedRepository {
  provider: ProviderId;
  externalId: string;
  owner: string;
  name: string;
  fullName: string;
  defaultBranch: string | null;
  htmlUrl: string;
  isPrivate: boolean;
}

export interface NormalizedAsset {
  externalId: string;
  name: string;
  contentType: string | null;
  sizeBytes: number;
  downloadUrl: string;
  /** Digest reported by the provider, lowercase hex, when available. */
  sha256: string | null;
}

export interface NormalizedRelease {
  provider: ProviderId;
  externalId: string;
  tagName: string;
  name: string | null;
  publishedAt: Date | null;
  isPrerelease: boolean;
  isDraft: boolean;
  htmlUrl: string | null;
  notes: string;
  assets: NormalizedAsset[];
}

export interface NormalizedCommit {
  sha: string;
  message: string;
  authorName: string | null;
  authoredAt: Date | null;
  htmlUrl: string | null;
}

export interface NormalizedBuild {
  externalId: string;
  name: string;
  runNumber: number | null;
  event: string | null;
  status: string;
  conclusion: string | null;
  headSha: string;
  htmlUrl: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
}

export interface NormalizedCheck {
  externalId: string;
  name: string;
  appName: string | null;
  status: string;
  conclusion: string | null;
  htmlUrl: string | null;
  completedAt: Date | null;
}

export interface Comparison {
  totalCommits: number;
  commits: NormalizedCommit[];
  htmlUrl: string | null;
}

export interface RepositoryProvider {
  readonly id: ProviderId;
  getRepository(ref: RepoRef): Promise<NormalizedRepository>;
  listReleases(ref: RepoRef, limit: number): Promise<NormalizedRelease[]>;
  getReleaseByTag(ref: RepoRef, tag: string): Promise<NormalizedRelease | null>;
  /** Resolves a tag or other ref to the full commit it points at. */
  getCommit(ref: RepoRef, gitRef: string): Promise<NormalizedCommit | null>;
  compare(ref: RepoRef, base: string, head: string): Promise<Comparison>;
}

export interface CIProvider {
  listRunsForCommit(ref: RepoRef, sha: string): Promise<NormalizedBuild[]>;
  listChecksForCommit(ref: RepoRef, sha: string): Promise<NormalizedCheck[]>;
}

export interface ArtifactProvider {
  /** Downloads a release asset, refusing anything larger than maxBytes. */
  downloadAsset(ref: RepoRef, asset: NormalizedAsset, maxBytes: number): Promise<Uint8Array>;
}

export interface SourceProvider extends RepositoryProvider, CIProvider, ArtifactProvider {
  /** Repositories visible to the connection (picker and discovery; paginates up to `limit`). */
  listRepositories?(query: string, limit: number): Promise<NormalizedRepository[]>;
  /** Checks the credentials; returns the account they belong to. */
  verify?(): Promise<{ account: string | null }>;
  /** Creates or updates Relaseal's webhook on a repository (idempotent by URL). */
  ensureWebhook?(ref: RepoRef, url: string, secret: string): Promise<{ id: string; created: boolean }>;
  /** Removes a webhook created by ensureWebhook; missing hooks are not an error. */
  deleteWebhook?(ref: RepoRef, id: string): Promise<void>;
  /** Sigstore bundles the platform holds for an artifact digest (GitHub artifact attestations). */
  listAttestations?(ref: RepoRef, sha256: string): Promise<unknown[]>;
}

/** An OAuth access token, refreshed on demand. */
export interface OAuthCredential {
  bearer(): Promise<string>;
}

/** A personal/access token, an OAuth credential, or nothing (public access). */
export type Credential = string | OAuthCredential | null;

export interface VulnerabilityQuery {
  purl: string | null;
  ecosystem: string | null;
  name: string;
  version: string;
}

export interface VulnerabilityRecord {
  id: string;
  aliases: string[];
  summary: string | null;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  cvssVector: string | null;
  publishedAt: Date | null;
  modifiedAt: Date | null;
  referenceUrls: string[];
  fixedVersions: string[];
}

export interface VulnerabilityProvider {
  readonly id: string;
  /** Returns, for each query index, the matching vulnerability records. */
  query(queries: VulnerabilityQuery[]): Promise<VulnerabilityRecord[][]>;
}

export class ProviderError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly retryable = false,
  ) {
    super(message);
  }
}
