// Typed mirror of db/migrations. The SQL migrations are the source of truth;
// tests/integration/schema.test.ts verifies that every column declared here exists.
import {

  uuid,
  text,
  timestamp,
  boolean,
  integer,
  bigint,
  jsonb,
  primaryKey,
  date,
} from "drizzle-orm/pg-core";

export { rs } from "./pg-schema";
import { rs } from "./pg-schema";
const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const orgId = () => uuid("organization_id").notNull();

export const organizations = rs.table("organizations", {
  id: uuid("id").primaryKey().defaultRandom(),
  slug: text("slug").notNull(),
  name: text("name").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  requireMfa: boolean("require_mfa").notNull().default(false),
});

export const users = rs.table("users", {
  id: uuid("id").primaryKey().defaultRandom(),
  email: text("email").notNull(),
  emailNormalized: text("email_normalized").notNull(),
  name: text("name").notNull(),
  passwordHash: text("password_hash").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  disabledAt: ts("disabled_at"),
  totpSecretEnc: text("totp_secret_enc"),
  totpPendingEnc: text("totp_pending_enc"),
  totpEnabledAt: ts("totp_enabled_at"),
  totpLastStep: bigint("totp_last_step", { mode: "number" }),
  recoveryCodeHashes: text("recovery_code_hashes").array().notNull().default([]),
  authSource: text("auth_source").$type<"password" | "sso">().notNull().default("password"),
  locale: text("locale").$type<"es" | "en">(),
});

export const sessions = rs.table("sessions", {
  id: uuid("id").primaryKey().defaultRandom(),
  userId: uuid("user_id").notNull(),
  tokenHash: text("token_hash").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  expiresAt: ts("expires_at").notNull(),
  lastSeenAt: ts("last_seen_at").notNull().defaultNow(),
  userAgent: text("user_agent"),
  authMethod: text("auth_method").$type<"password" | "sso">().notNull().default("password"),
  ssoOrganizationId: uuid("sso_organization_id"),
});

export const authRateLimits = rs.table("auth_rate_limits", {
  key: text("key").primaryKey(),
  count: integer("count").notNull(),
  windowStart: ts("window_start").notNull(),
});

export const memberships = rs.table(
  "memberships",
  {
    organizationId: orgId(),
    userId: uuid("user_id").notNull(),
    role: text("role").$type<Role>().notNull(),
    createdAt: ts("created_at").notNull().defaultNow(),
    notifyEmail: boolean("notify_email").notNull().default(true),
  },
  (t) => [primaryKey({ columns: [t.organizationId, t.userId] })],
);

export type Role = "OWNER" | "ADMIN" | "ENGINEER" | "SECURITY" | "VIEWER";

export const products = rs.table("products", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  slug: text("slug").notNull(),
  name: text("name").notNull(),
  description: text("description").notNull().default(""),
  productType: text("product_type").notNull().default("software"),
  requiredEvidence: text("required_evidence").array().notNull(),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
  archivedAt: ts("archived_at"),
  intendedPurpose: text("intended_purpose").notNull().default(""),
  manufacturerName: text("manufacturer_name"),
  manufacturerAddress: text("manufacturer_address"),
  securityContact: text("security_contact"),
  cvdPolicyUrl: text("cvd_policy_url"),
  markets: text("markets").array().notNull().default([]),
  distribution: text("distribution").array().notNull().default([]),
  remoteDataProcessing: boolean("remote_data_processing"),
});

export const providerConnections = rs.table("provider_connections", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  provider: text("provider").notNull(),
  mode: text("mode").$type<"public" | "github_app" | "token" | "oauth">().notNull(),
  displayName: text("display_name").notNull(),
  externalAccount: text("external_account"),
  installationId: bigint("installation_id", { mode: "number" }),
  status: text("status").notNull().default("active"),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
  baseUrl: text("base_url"),
  credentialsEnc: text("credentials_enc"),
  webhookSecretEnc: text("webhook_secret_enc"),
  lastVerifiedAt: ts("last_verified_at"),
  lastError: text("last_error"),
  autoDiscover: boolean("auto_discover").notNull().default(true),
  autoImport: boolean("auto_import").notNull().default(false),
  manageWebhooks: boolean("manage_webhooks").notNull().default(true),
  discoverFilter: text("discover_filter"),
  lastDiscoveredAt: ts("last_discovered_at"),
  discoverError: text("discover_error"),
});

export const discoveredRepositories = rs.table("discovered_repositories", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  connectionId: uuid("connection_id").notNull(),
  provider: text("provider").notNull(),
  externalId: text("external_id").notNull(),
  owner: text("owner").notNull(),
  name: text("name").notNull(),
  fullName: text("full_name").notNull(),
  htmlUrl: text("html_url"),
  defaultBranch: text("default_branch"),
  isPrivate: boolean("is_private").notNull().default(false),
  status: text("status").$type<"pending" | "imported" | "ignored" | "gone">().notNull().default("pending"),
  repositoryId: uuid("repository_id"),
  firstSeenAt: ts("first_seen_at").notNull().defaultNow(),
  lastSeenAt: ts("last_seen_at").notNull().defaultNow(),
  decidedBy: uuid("decided_by"),
  decidedAt: ts("decided_at"),
});

export const repositories = rs.table("repositories", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  connectionId: uuid("connection_id").notNull(),
  provider: text("provider").notNull(),
  externalId: text("external_id").notNull(),
  owner: text("owner").notNull(),
  name: text("name").notNull(),
  fullName: text("full_name").notNull(),
  defaultBranch: text("default_branch"),
  htmlUrl: text("html_url"),
  isPrivate: boolean("is_private").notNull().default(false),
  status: text("status").notNull().default("active"),
  lastSyncedAt: ts("last_synced_at"),
  syncError: text("sync_error"),
  metadata: jsonb("metadata").notNull().default({}),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const releases = rs.table("releases", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  repositoryId: uuid("repository_id"),
  version: text("version").notNull(),
  tagName: text("tag_name"),
  name: text("name"),
  providerReleaseId: text("provider_release_id"),
  commitSha: text("commit_sha"),
  publishedAt: ts("published_at"),
  isPrerelease: boolean("is_prerelease").notNull().default(false),
  source: text("source").$type<"provider" | "manual">().notNull(),
  htmlUrl: text("html_url"),
  createdBy: uuid("created_by"),
  discoveredAt: ts("discovered_at").notNull().defaultNow(),
  lastCollectedAt: ts("last_collected_at"),
  supportEnd: date("support_end", { mode: "string" }),
  supportNote: text("support_note"),
});

export const builds = rs.table("builds", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  provider: text("provider").notNull(),
  externalId: text("external_id").notNull(),
  name: text("name").notNull(),
  runNumber: integer("run_number"),
  event: text("event"),
  status: text("status").notNull(),
  conclusion: text("conclusion"),
  headSha: text("head_sha"),
  htmlUrl: text("html_url"),
  startedAt: ts("started_at"),
  completedAt: ts("completed_at"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const artifacts = rs.table("artifacts", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  buildId: uuid("build_id"),
  provider: text("provider").notNull(),
  externalId: text("external_id").notNull(),
  name: text("name").notNull(),
  kind: text("kind").notNull(),
  contentType: text("content_type"),
  sizeBytes: bigint("size_bytes", { mode: "number" }),
  downloadUrl: text("download_url"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const artifactHashes = rs.table("artifact_hashes", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  artifactId: uuid("artifact_id").notNull(),
  algorithm: text("algorithm").notNull(),
  value: text("value").notNull(),
  source: text("source").notNull(),
  recordedAt: ts("recorded_at").notNull().defaultNow(),
});

export const checkRuns = rs.table("check_runs", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  provider: text("provider").notNull(),
  externalId: text("external_id").notNull(),
  name: text("name").notNull(),
  appName: text("app_name"),
  category: text("category").$type<"security" | "test" | "build" | "other">().notNull(),
  status: text("status").notNull(),
  conclusion: text("conclusion"),
  htmlUrl: text("html_url"),
  completedAt: ts("completed_at"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const sboms = rs.table("sboms", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  format: text("format").$type<"cyclonedx" | "spdx">().notNull(),
  specVersion: text("spec_version"),
  source: text("source").$type<"upload" | "release_asset">().notNull(),
  sourceRef: text("source_ref").notNull(),
  rawSha256: text("raw_sha256").notNull(),
  sizeBytes: integer("size_bytes").notNull(),
  componentCount: integer("component_count").notNull().default(0),
  tool: text("tool"),
  documentSerial: text("document_serial"),
  status: text("status").$type<"pending" | "parsed" | "failed">().notNull().default("pending"),
  error: text("error"),
  warnings: jsonb("warnings").$type<string[]>().notNull().default([]),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const sbomDocuments = rs.table("sbom_documents", {
  sbomId: uuid("sbom_id").primaryKey(),
  organizationId: orgId(),
  raw: text("raw").notNull(),
});

export const components = rs.table("components", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  identity: text("identity").notNull(),
  ecosystem: text("ecosystem").notNull(),
  namespace: text("namespace"),
  name: text("name").notNull(),
});

export const componentVersions = rs.table("component_versions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  componentId: uuid("component_id").notNull(),
  version: text("version").notNull().default(""),
  purl: text("purl"),
});

export const sbomComponents = rs.table("sbom_components", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  sbomId: uuid("sbom_id").notNull(),
  componentVersionId: uuid("component_version_id").notNull(),
  bomRef: text("bom_ref"),
  licenses: text("licenses").array().notNull(),
  scope: text("scope"),
  supplier: text("supplier"),
  hashes: jsonb("hashes").$type<Record<string, string>>().notNull().default({}),
});

export const vulnerabilities = rs.table("vulnerabilities", {
  id: text("id").primaryKey(),
  aliases: text("aliases").array().notNull(),
  summary: text("summary"),
  severity: text("severity").$type<Severity>().notNull().default("UNKNOWN"),
  cvssVector: text("cvss_vector"),
  publishedAt: ts("published_at"),
  modifiedAt: ts("modified_at"),
  source: text("source").notNull().default("osv"),
  referenceUrls: text("reference_urls").array().notNull(),
  fetchedAt: ts("fetched_at").notNull().defaultNow(),
});
export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export const vulnerabilityScans = rs.table("vulnerability_scans", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  sbomId: uuid("sbom_id").notNull(),
  provider: text("provider").notNull(),
  status: text("status").$type<"running" | "completed" | "failed">().notNull(),
  componentsQueried: integer("components_queried").notNull().default(0),
  findings: integer("findings").notNull().default(0),
  error: text("error"),
  startedAt: ts("started_at").notNull().defaultNow(),
  completedAt: ts("completed_at"),
});

export type OccurrenceStatus =
  | "OPEN"
  | "UNDER_REVIEW"
  | "AFFECTED"
  | "NOT_AFFECTED"
  | "FIXED"
  | "ACCEPTED_RISK";

export const vulnerabilityOccurrences = rs.table("vulnerability_occurrences", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  componentVersionId: uuid("component_version_id").notNull(),
  vulnerabilityId: text("vulnerability_id").notNull(),
  source: text("source").notNull(),
  firstScanId: uuid("first_scan_id").notNull(),
  lastScanId: uuid("last_scan_id").notNull(),
  firstDetectedAt: ts("first_detected_at").notNull().defaultNow(),
  fixedVersions: text("fixed_versions").array().notNull(),
  status: text("status").$type<OccurrenceStatus>().notNull().default("OPEN"),
  statusUpdatedAt: ts("status_updated_at").notNull().defaultNow(),
});

export const vulnerabilityDecisions = rs.table("vulnerability_decisions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  occurrenceId: uuid("occurrence_id").notNull(),
  previousDecisionId: uuid("previous_decision_id"),
  status: text("status").$type<Exclude<OccurrenceStatus, "OPEN">>().notNull(),
  vexStatus: text("vex_status").notNull(),
  justification: text("justification"),
  impactStatement: text("impact_statement"),
  actionStatement: text("action_statement"),
  ticketUrl: text("ticket_url"),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const riskReviews = rs.table("risk_reviews", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  outcome: text("outcome")
    .$type<"acceptable" | "acceptable_with_conditions" | "not_acceptable">()
    .notNull(),
  summary: text("summary").notNull(),
  residualRisks: text("residual_risks").notNull().default(""),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const approvals = rs.table("approvals", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  decision: text("decision").$type<"approved" | "revoked">().notNull(),
  passportDigest: text("passport_digest").notNull(),
  comment: text("comment").notNull().default(""),
  actorUserId: uuid("actor_user_id").notNull(),
  actorRole: text("actor_role").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export type EvidenceType =
  | "SOURCE_SNAPSHOT"
  | "RELEASE_METADATA"
  | "CI_RUN"
  | "ARTIFACT"
  | "CHECK_RUN"
  | "SBOM"
  | "VULNERABILITY_SCAN"
  | "VULNERABILITY_DECISION"
  | "RISK_REVIEW"
  | "APPROVAL"
  | "DOCUMENT"
  | "NOTE"
  | "SIGNATURE"
  | "PROVENANCE";

export const evidence = rs.table("evidence", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  releaseId: uuid("release_id"),
  type: text("type").$type<EvidenceType>().notNull(),
  title: text("title").notNull(),
  source: text("source").notNull(),
  sourceType: text("source_type").notNull(),
  externalId: text("external_id").notNull(),
  sourceUrl: text("source_url"),
  sourceTimestamp: ts("source_timestamp"),
  capturedAt: ts("captured_at").notNull().defaultNow(),
  capturedBy: uuid("captured_by"),
  contentHash: text("content_hash").notNull(),
  normalized: jsonb("normalized").notNull(),
  status: text("status").$type<"active" | "superseded">().notNull().default("active"),
  supersededBy: uuid("superseded_by"),
});

export const evidenceLinks = rs.table(
  "evidence_links",
  {
    evidenceId: uuid("evidence_id").notNull(),
    organizationId: orgId(),
    entityType: text("entity_type").notNull(),
    entityId: uuid("entity_id").notNull(),
  },
  (t) => [primaryKey({ columns: [t.evidenceId, t.entityType, t.entityId] })],
);

export const passportRecords = rs.table("passport_records", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  kind: text("kind").$type<"export" | "approval">().notNull(),
  digest: text("digest").notNull(),
  document: jsonb("document").notNull(),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const auditEvents = rs.table("audit_events", {
  id: bigint("id", { mode: "number" }).primaryKey(),
  organizationId: orgId(),
  actorType: text("actor_type").$type<"user" | "system" | "provider" | "api">().notNull(),
  actorId: text("actor_id"),
  action: text("action").notNull(),
  entityType: text("entity_type").notNull(),
  entityId: text("entity_id"),
  metadata: jsonb("metadata").$type<Record<string, unknown>>().notNull().default({}),
  createdAt: ts("created_at").notNull(),
  prevHash: text("prev_hash"),
  hash: text("hash").notNull(),
  seq: bigint("seq", { mode: "number" }).notNull(),
});

export const auditHeads = rs.table("audit_heads", {
  organizationId: uuid("organization_id").primaryKey(),
  seq: bigint("seq", { mode: "number" }).notNull(),
  hash: text("hash").notNull(),
});

export const invitations = rs.table("invitations", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  emailNormalized: text("email_normalized").notNull(),
  role: text("role").$type<Role>().notNull(),
  invitedBy: uuid("invited_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  expiresAt: ts("expires_at").notNull().defaultNow(),
  acceptedAt: ts("accepted_at"),
  revokedAt: ts("revoked_at"),
});

export const jobs = rs.table("jobs", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  kind: text("kind").notNull(),
  payload: jsonb("payload").$type<Record<string, unknown>>().notNull().default({}),
  status: text("status").$type<"queued" | "running" | "succeeded" | "failed">().notNull(),
  attempts: integer("attempts").notNull().default(0),
  maxAttempts: integer("max_attempts").notNull().default(5),
  runAfter: ts("run_after").notNull().defaultNow(),
  lockedUntil: ts("locked_until"),
  lastError: text("last_error"),
  dedupeKey: text("dedupe_key"),
  createdAt: ts("created_at").notNull().defaultNow(),
  finishedAt: ts("finished_at"),
});

export const webhookDeliveries = rs.table("webhook_deliveries", {
  deliveryId: text("delivery_id").primaryKey(),
  provider: text("provider").notNull(),
  event: text("event").notNull(),
  receivedAt: ts("received_at").notNull().defaultNow(),
  status: text("status").notNull(),
  detail: text("detail"),
});

export * from "./schema-phase2";
export * from "./schema-phase3";
export * from "./schema-cra";
export * from "./schema-enterprise";
