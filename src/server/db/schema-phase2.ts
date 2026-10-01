// Phase 2 tables (db/migrations/0003_compliance.sql): inventory, support lifecycle,
// compliance engine, risk register, technical file, incidents, approvals, AI records.
import { uuid, text, timestamp, boolean, integer, jsonb, primaryKey, date } from "drizzle-orm/pg-core";
import { rs } from "./pg-schema";

const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const orgId = () => uuid("organization_id").notNull();
const day = (name: string) => date(name, { mode: "string" });

export const productVariants = rs.table("product_variants", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  name: text("name").notNull(),
  description: text("description").notNull().default(""),
  hardware: boolean("hardware").notNull().default(false),
  createdAt: ts("created_at").notNull().defaultNow(),
  archivedAt: ts("archived_at"),
});

export type ReleaseRule = "all" | "latest_minor_per_major" | "latest_only" | "explicit";

export const supportPolicies = rs.table("support_policies", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  supportStart: day("support_start").notNull(),
  supportEnd: day("support_end").notNull(),
  updatePolicy: text("update_policy").notNull(),
  rationale: text("rationale").notNull().default(""),
  endDatePublished: boolean("end_date_published").notNull().default(false),
  releaseRule: text("release_rule").$type<ReleaseRule>().notNull().default("all"),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const scopeAssessments = rs.table("scope_assessments", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  frameworkId: text("framework_id").notNull(),
  rulesVersion: text("rules_version").notNull(),
  answers: jsonb("answers").$type<{ answers: Record<string, string>; categories: string[] }>().notNull(),
  outcome: text("outcome").notNull(),
  findings: jsonb("findings").$type<unknown[]>().notNull(),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const frameworks = rs.table("frameworks", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  version: text("version").notNull(),
  officialTitle: text("official_title").notNull(),
  officialUrl: text("official_url").notNull(),
  sourceConsulted: day("source_consulted").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const requirements = rs.table("requirements", {
  id: text("id").primaryKey(),
  frameworkId: text("framework_id").notNull(),
  reference: text("reference").notNull(),
  title: text("title").notNull(),
  description: text("description").notNull(),
  category: text("category").notNull(),
  officialUrl: text("official_url").notNull(),
  appliesFrom: day("applies_from"),
  sort: integer("sort").notNull(),
  applicability: jsonb("applicability").notNull().default({}),
});

export const controls = rs.table("controls", {
  id: text("id").primaryKey(),
  title: text("title").notNull(),
  description: text("description").notNull(),
  evidenceRule: jsonb("evidence_rule").notNull(),
  freshnessDays: integer("freshness_days"),
});

export const controlRequirements = rs.table(
  "control_requirements",
  { controlId: text("control_id").notNull(), requirementId: text("requirement_id").notNull() },
  (t) => [primaryKey({ columns: [t.controlId, t.requirementId] })],
);

export type MappingStatusDb = "NOT_ASSESSED" | "IN_PROGRESS" | "EVIDENCE_AVAILABLE" | "REVIEW_REQUIRED" | "NOT_APPLICABLE_WITH_REASON";

export const requirementMappings = rs.table("requirement_mappings", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  requirementId: text("requirement_id").notNull(),
  status: text("status").$type<MappingStatusDb>().notNull().default("NOT_ASSESSED"),
  ownerUserId: uuid("owner_user_id"),
  notes: text("notes").notNull().default(""),
  notApplicableReason: text("not_applicable_reason"),
  reviewDue: day("review_due"),
  updatedBy: uuid("updated_by"),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const requirementMappingEvents = rs.table("requirement_mapping_events", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  mappingId: uuid("mapping_id").notNull(),
  snapshot: jsonb("snapshot").$type<Record<string, unknown>>().notNull(),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const risks = rs.table("risks", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  key: text("key").notNull(),
  status: text("status").$type<"draft" | "in_review" | "approved" | "retired">().notNull().default("draft"),
  currentRevision: integer("current_revision").notNull().default(1),
  createdAt: ts("created_at").notNull().defaultNow(),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const riskRevisions = rs.table("risk_revisions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  riskId: uuid("risk_id").notNull(),
  revision: integer("revision").notNull(),
  content: jsonb("content").$type<Record<string, unknown>>().notNull(),
  digest: text("digest").notNull(),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const technicalDocuments = rs.table("technical_documents", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  frameworkId: text("framework_id").notNull(),
  title: text("title").notNull(),
  currentVersion: integer("current_version").notNull().default(0),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const technicalDocumentVersions = rs.table("technical_document_versions", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  documentId: uuid("document_id").notNull(),
  version: integer("version").notNull(),
  sections: jsonb("sections").$type<unknown[]>().notNull(),
  digest: text("digest").notNull(),
  changeNote: text("change_note").notNull().default(""),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export type IncidentKindDb = "actively_exploited_vulnerability" | "severe_incident" | "vulnerability_case";

export const incidents = rs.table("incidents", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  reference: text("reference").notNull(),
  kind: text("kind").$type<IncidentKindDb>().notNull(),
  title: text("title").notNull(),
  status: text("status").$type<"open" | "reporting" | "monitoring" | "closed">().notNull().default("open"),
  vulnerabilityId: text("vulnerability_id"),
  awareAt: ts("aware_at").notNull(),
  correctiveMeasureAt: ts("corrective_measure_at"),
  notificationSubmittedAt: ts("notification_submitted_at"),
  srpNotificationId: text("srp_notification_id"),
  summary: text("summary").notNull().default(""),
  ownerUserId: uuid("owner_user_id"),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const incidentReleases = rs.table(
  "incident_releases",
  {
    incidentId: uuid("incident_id").notNull(),
    organizationId: orgId(),
    releaseId: uuid("release_id").notNull(),
    addedBy: uuid("added_by"),
    createdAt: ts("created_at").notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.incidentId, t.releaseId] })],
);

export const incidentEvents = rs.table("incident_events", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  incidentId: uuid("incident_id").notNull(),
  kind: text("kind").notNull(),
  body: text("body").notNull().default(""),
  occurredAt: ts("occurred_at").notNull().defaultNow(),
  actorUserId: uuid("actor_user_id"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export type ReportStage = "early_warning" | "notification" | "final_report" | "intermediate" | "user_notice";

export const incidentReports = rs.table("incident_reports", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  incidentId: uuid("incident_id").notNull(),
  stage: text("stage").$type<ReportStage>().notNull(),
  revision: integer("revision").notNull(),
  content: jsonb("content").$type<Record<string, string>>().notNull(),
  digest: text("digest").notNull(),
  actorUserId: uuid("actor_user_id").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export type ApprovalSubject = "risk_revision" | "technical_document_version" | "incident_report" | "scope_assessment" | "conformity_declaration" | "security_advisory";

export const decisionApprovals = rs.table("decision_approvals", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  subjectType: text("subject_type").$type<ApprovalSubject>().notNull(),
  subjectId: uuid("subject_id").notNull(),
  subjectDigest: text("subject_digest").notNull(),
  decision: text("decision").$type<"approved" | "rejected">().notNull(),
  comment: text("comment").notNull().default(""),
  actorUserId: uuid("actor_user_id").notNull(),
  actorRole: text("actor_role").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const aiAnalyses = rs.table("ai_analyses", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  purpose: text("purpose").notNull(),
  subjectType: text("subject_type"),
  subjectId: uuid("subject_id"),
  provider: text("provider").notNull(),
  model: text("model").notNull(),
  promptDigest: text("prompt_digest").notNull(),
  inputRefs: jsonb("input_refs").$type<unknown[]>().notNull().default([]),
  output: text("output").notNull(),
  citations: jsonb("citations").$type<{ type: string; id: string; label: string }[]>().notNull().default([]),
  reviewState: text("review_state").$type<"draft" | "accepted" | "rejected">().notNull().default("draft"),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  reviewedBy: uuid("reviewed_by"),
  reviewedAt: ts("reviewed_at"),
});
