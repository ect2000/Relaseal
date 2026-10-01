// Enterprise tables (db/migrations/0011_enterprise.sql): SSO, SCIM, billing, share links,
// issue trackers.
import { uuid, text, timestamp, boolean, integer, primaryKey } from "drizzle-orm/pg-core";
import { rs } from "./pg-schema";

const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const orgId = () => uuid("organization_id").notNull();
type MemberRole = "ADMIN" | "ENGINEER" | "SECURITY" | "VIEWER";

export const ssoConnections = rs.table("sso_connections", {
  organizationId: uuid("organization_id").primaryKey(),
  protocol: text("protocol").$type<"oidc" | "saml">().notNull(),
  enabled: boolean("enabled").notNull().default(false),
  issuer: text("issuer"),
  clientId: text("client_id"),
  clientSecretEnc: text("client_secret_enc"),
  idpEntryPoint: text("idp_entry_point"),
  idpIssuer: text("idp_issuer"),
  idpCertificate: text("idp_certificate"),
  enforce: boolean("enforce").notNull().default(false),
  jitProvisioning: boolean("jit_provisioning").notNull().default(true),
  defaultRole: text("default_role").$type<MemberRole>().notNull().default("VIEWER"),
  updatedBy: uuid("updated_by"),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const ssoDomains = rs.table("sso_domains", {
  domain: text("domain").primaryKey(),
  organizationId: orgId(),
  verificationToken: text("verification_token").notNull(),
  verifiedAt: ts("verified_at"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const scimTokens = rs.table("scim_tokens", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  tokenHash: text("token_hash").notNull(),
  prefix: text("prefix").notNull(),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
  lastUsedAt: ts("last_used_at"),
  revokedAt: ts("revoked_at"),
});

export const scimIdentities = rs.table(
  "scim_identities",
  {
    organizationId: orgId(),
    userId: uuid("user_id").notNull(),
    externalId: text("external_id"),
    active: boolean("active").notNull().default(true),
    updatedAt: ts("updated_at").notNull().defaultNow(),
  },
  (t) => [primaryKey({ columns: [t.organizationId, t.userId] })],
);

export type Plan = "trial" | "team" | "business" | "enterprise" | "free";

export const subscriptions = rs.table("subscriptions", {
  organizationId: uuid("organization_id").primaryKey(),
  plan: text("plan").$type<Plan>().notNull().default("trial"),
  status: text("status").$type<"trialing" | "active" | "past_due" | "canceled" | "incomplete">().notNull().default("trialing"),
  trialEndsAt: ts("trial_ends_at"),
  currentPeriodEnd: ts("current_period_end"),
  stripeCustomerId: text("stripe_customer_id"),
  stripeSubscriptionId: text("stripe_subscription_id"),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const billingEvents = rs.table("billing_events", {
  eventId: text("event_id").primaryKey(),
  type: text("type").notNull(),
  receivedAt: ts("received_at").notNull().defaultNow(),
});

export const shareLinks = rs.table("share_links", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  productId: uuid("product_id").notNull(),
  releaseId: uuid("release_id"),
  tokenHash: text("token_hash").notNull(),
  label: text("label").notNull(),
  includeSbom: boolean("include_sbom").notNull().default(true),
  includeVex: boolean("include_vex").notNull().default(true),
  includeDeclaration: boolean("include_declaration").notNull().default(true),
  expiresAt: ts("expires_at"),
  revokedAt: ts("revoked_at"),
  views: integer("views").notNull().default(0),
  lastViewedAt: ts("last_viewed_at"),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const trackerConnections = rs.table("tracker_connections", {
  organizationId: uuid("organization_id").primaryKey(),
  provider: text("provider").$type<"jira" | "linear">().notNull(),
  baseUrl: text("base_url"),
  projectKey: text("project_key"),
  credentialsEnc: text("credentials_enc").notNull(),
  autoCreateSeverity: text("auto_create_severity").$type<"CRITICAL" | "HIGH" | null>(),
  updatedBy: uuid("updated_by"),
  updatedAt: ts("updated_at").notNull().defaultNow(),
});

export const issueLinks = rs.table("issue_links", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  entityType: text("entity_type").$type<"vulnerability_occurrence" | "risk" | "incident">().notNull(),
  entityId: uuid("entity_id").notNull(),
  provider: text("provider").$type<"jira" | "linear">().notNull(),
  issueKey: text("issue_key").notNull(),
  issueId: text("issue_id").notNull(),
  url: text("url").notNull(),
  status: text("status"),
  statusCategory: text("status_category").$type<"todo" | "in_progress" | "done" | null>(),
  syncedAt: ts("synced_at"),
  createdBy: uuid("created_by"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const ssoAssertions = rs.table("sso_assertions", {
  id: text("id").primaryKey(),
  expiresAt: ts("expires_at").notNull(),
});
