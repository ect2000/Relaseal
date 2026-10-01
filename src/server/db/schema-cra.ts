// CRA output tables (db/migrations/0009_cra_outputs.sql): SRP submissions, CVD, CSAF
// advisories, EU declarations of conformity.
import { uuid, text, timestamp, boolean, integer, jsonb } from "drizzle-orm/pg-core";
import { rs } from "./pg-schema";
import type { ReportStage } from "./schema-phase2";

const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const orgId = () => uuid("organization_id").notNull();

export const incidentSubmissions = rs.table("incident_submissions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  incidentId: uuid("incident_id").notNull(),
  stage: text("stage").$type<ReportStage>().notNull(),
  channel: text("channel").$type<"enisa_srp" | "csirt_direct" | "users">().notNull().default("enisa_srp"),
  reportId: uuid("report_id"),
  reportDigest: text("report_digest"),
  externalReference: text("external_reference"),
  submittedAt: ts("submitted_at").notNull(),
  pecInvoked: boolean("pec_invoked").notNull().default(false),
  pecReasons: text("pec_reasons").notNull().default(""),
  note: text("note").notNull().default(""),
  submittedBy: uuid("submitted_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const disclosurePolicies = rs.table("disclosure_policies", {
  organizationId: uuid("organization_id").primaryKey(),
  published: boolean("published").notNull().default(false),
  contactEmail: text("contact_email"),
  contactUrl: text("contact_url"),
  encryptionUrl: text("encryption_url"),
  websiteUrl: text("website_url"),
  languages: text("languages").notNull().default("es, en"),
  acknowledgeDays: integer("acknowledge_days").notNull().default(5),
  triageDays: integer("triage_days").notNull().default(10),
  disclosureDays: integer("disclosure_days").notNull().default(90),
  safeHarbor: boolean("safe_harbor").notNull().default(true),
  intakeEnabled: boolean("intake_enabled").notNull().default(true),
  extraTextEs: text("extra_text_es").notNull().default(""),
  extraTextEn: text("extra_text_en").notNull().default(""),
  updatedBy: uuid("updated_by"),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const vulnerabilityReports = rs.table("vulnerability_reports", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id"),
  productText: text("product_text").notNull().default(""),
  reporterName: text("reporter_name").notNull().default(""),
  reporterEmail: text("reporter_email").notNull(),
  title: text("title").notNull(),
  description: text("description").notNull(),
  disclosureConsent: boolean("disclosure_consent").notNull().default(false),
  status: text("status").$type<"new" | "acknowledged" | "triaged" | "case_opened" | "rejected">().notNull().default("new"),
  incidentId: uuid("incident_id"),
  sourceIpHash: text("source_ip_hash"),
  receivedAt: ts("received_at").notNull().defaultNow(),
});

export const securityAdvisories = rs.table("security_advisories", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  trackingId: text("tracking_id").notNull(),
  title: text("title").notNull(),
  status: text("status").$type<"draft" | "interim" | "final">().notNull().default("draft"),
  tlp: text("tlp").$type<"WHITE" | "GREEN" | "AMBER" | "RED">().notNull().default("WHITE"),
  vulnerabilityIds: text("vulnerability_ids").array().notNull().default([]),
  releaseIds: uuid("release_ids").array().notNull().default([]),
  summary: text("summary").notNull().default(""),
  version: integer("version").notNull().default(0),
  initialReleaseDate: ts("initial_release_date"),
  currentReleaseDate: ts("current_release_date"),
  published: boolean("published").notNull().default(false),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const advisoryRevisions = rs.table("advisory_revisions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  advisoryId: uuid("advisory_id").notNull(),
  version: integer("version").notNull(),
  document: jsonb("document").$type<Record<string, unknown>>().notNull(),
  digest: text("digest").notNull(),
  changeSummary: text("change_summary").notNull().default(""),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const conformityDeclarations = rs.table("conformity_declarations", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  revision: integer("revision").notNull(),
  content: jsonb("content").$type<Record<string, string>>().notNull(),
  digest: text("digest").notNull(),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const artifactAttestations = rs.table("artifact_attestations", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  releaseId: uuid("release_id").notNull(),
  artifactId: uuid("artifact_id"),
  kind: text("kind").$type<"signature" | "provenance" | "attestation">().notNull(),
  predicateType: text("predicate_type"),
  subjects: jsonb("subjects").$type<{ name: string; digest: Record<string, string> }[]>().notNull().default([]),
  verified: boolean("verified").notNull(),
  verificationError: text("verification_error"),
  signerIdentity: text("signer_identity"),
  signerIssuer: text("signer_issuer"),
  builderId: text("builder_id"),
  sourceRepository: text("source_repository"),
  sourceCommit: text("source_commit"),
  commitMatches: boolean("commit_matches"),
  subjectMatches: boolean("subject_matches"),
  bundleSha256: text("bundle_sha256").notNull(),
  bundle: jsonb("bundle").$type<Record<string, unknown>>().notNull(),
  origin: text("origin").$type<"api" | "registry" | "upload" | "provider">().notNull(),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
});
