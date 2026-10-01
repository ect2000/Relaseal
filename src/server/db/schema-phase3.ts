// Phase 3 tables (db/migrations/0004_platform.sql): API tokens and outbound webhooks.
import { uuid, text, timestamp, boolean, integer, jsonb } from "drizzle-orm/pg-core";
import { rs } from "./pg-schema";

const ts = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });
const orgId = () => uuid("organization_id").notNull();

export const apiTokens = rs.table("api_tokens", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  name: text("name").notNull(),
  prefix: text("prefix").notNull(),
  tokenHash: text("token_hash").notNull(),
  scopes: text("scopes").array().$type<("read" | "write")[]>().notNull(),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  lastUsedAt: ts("last_used_at"),
  expiresAt: ts("expires_at"),
  revokedAt: ts("revoked_at"),
});

export const webhookEndpoints = rs.table("webhook_endpoints", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  url: text("url").notNull(),
  secretEnc: text("secret_enc").notNull(),
  events: text("events").array().notNull(),
  active: boolean("active").notNull().default(true),
  createdBy: uuid("created_by").notNull(),
  createdAt: ts("created_at").notNull().defaultNow(),
  lastStatus: integer("last_status"),
  lastDeliveredAt: ts("last_delivered_at"),
  consecutiveFailures: integer("consecutive_failures").notNull().default(0),
});

export const outboundEvents = rs.table("outbound_events", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  type: text("type").notNull(),
  payload: jsonb("payload").$type<Record<string, unknown>>().notNull(),
  dedupeKey: text("dedupe_key"),
  createdAt: ts("created_at").notNull().defaultNow(),
});

export const webhookDeliveriesOut = rs.table("webhook_deliveries_out", {
  id: uuid("id").primaryKey().defaultRandom(),
  organizationId: orgId(),
  endpointId: uuid("endpoint_id").notNull(),
  eventId: uuid("event_id").notNull(),
  status: text("status").$type<"pending" | "delivered" | "failed">().notNull().default("pending"),
  attempts: integer("attempts").notNull().default(0),
  responseStatus: integer("response_status"),
  error: text("error"),
  createdAt: ts("created_at").notNull().defaultNow(),
  deliveredAt: ts("delivered_at"),
});
