// Organization API tokens for the public API (CI pipelines, internal tools).
// Shown once; only a SHA-256 hash is stored. Format: rsl_<8 hex prefix>_<secret>.
import { createHash, randomBytes } from "node:crypto";
import { and, desc, eq, isNull, sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { apiTokens, memberships } from "../db/schema";
import { audit, ServiceError, type Actor } from "./core";

const hash = (t: string) => createHash("sha256").update(t).digest("hex");
export type Scope = "read" | "write";

export async function createApiToken(actor: Actor, input: { name: string; scopes: string[]; expiresInDays?: number | null }) {
  const name = input.name.trim();
  if (name.length < 2 || name.length > 80) throw new ServiceError("Token name must be 2–80 characters.");
  const scopes = (["read", "write"] as const).filter((s) => input.scopes.includes(s));
  if (!scopes.length) throw new ServiceError("Choose at least one scope.");
  if (scopes.includes("write") && !scopes.includes("read")) scopes.unshift("read");
  const days = input.expiresInDays ?? 90;
  if (!Number.isInteger(days) || days < 1 || days > 730) throw new ServiceError("Expiry must be 1–730 days.");
  const [{ n }] = await systemDb()
    .select({ n: sql<number>`count(*)::int` })
    .from(apiTokens)
    .where(and(eq(apiTokens.organizationId, actor.orgId), isNull(apiTokens.revokedAt)));
  if (n >= 50) throw new ServiceError("Too many active tokens. Revoke unused ones first.", "conflict");
  const prefix = randomBytes(4).toString("hex");
  const token = `rsl_${prefix}_${randomBytes(24).toString("base64url")}`;
  const [row] = await systemDb()
    .insert(apiTokens)
    .values({ organizationId: actor.orgId, name, prefix, tokenHash: hash(token), scopes, createdBy: actor.userId!, expiresAt: new Date(Date.now() + days * 86_400_000) })
    .returning({ id: apiTokens.id });
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "api_token.created", "api_token", row.id, { name, prefix, scopes, days }));
  return { token, prefix };
}

export async function listApiTokens(orgId: string) {
  return systemDb()
    .select({ id: apiTokens.id, name: apiTokens.name, prefix: apiTokens.prefix, scopes: apiTokens.scopes, createdAt: apiTokens.createdAt, lastUsedAt: apiTokens.lastUsedAt, expiresAt: apiTokens.expiresAt, revokedAt: apiTokens.revokedAt })
    .from(apiTokens)
    .where(eq(apiTokens.organizationId, orgId))
    .orderBy(desc(apiTokens.createdAt));
}

export async function revokeApiToken(actor: Actor, id: string) {
  const rows = await systemDb()
    .update(apiTokens)
    .set({ revokedAt: new Date() })
    .where(and(eq(apiTokens.id, id), eq(apiTokens.organizationId, actor.orgId), isNull(apiTokens.revokedAt)))
    .returning({ id: apiTokens.id, prefix: apiTokens.prefix });
  if (!rows.length) throw new ServiceError("Token not found.", "not_found");
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "api_token.revoked", "api_token", id, { prefix: rows[0].prefix }));
}

export interface ApiPrincipal {
  orgId: string;
  tokenId: string;
  prefix: string;
  scopes: Scope[];
}

/** Resolves a bearer token; null for missing, malformed, revoked or expired tokens. */
export async function authenticateApiToken(header: string | null): Promise<ApiPrincipal | null> {
  const m = /^Bearer (rsl_[0-9a-f]{8}_[A-Za-z0-9_-]{32})$/.exec(header ?? "");
  if (!m) return null;
  const [row] = await systemDb().select().from(apiTokens).where(eq(apiTokens.tokenHash, hash(m[1]))).limit(1);
  if (!row || row.revokedAt || (row.expiresAt && row.expiresAt < new Date())) return null;
  // A token is only as valid as its creator's continuing authority in the organization.
  const [member] = await systemDb()
    .select({ role: memberships.role })
    .from(memberships)
    .where(and(eq(memberships.organizationId, row.organizationId), eq(memberships.userId, row.createdBy)));
  if (!member || (member.role !== "OWNER" && member.role !== "ADMIN")) return null;
  if (!row.lastUsedAt || Date.now() - row.lastUsedAt.getTime() > 300_000)
    await systemDb().update(apiTokens).set({ lastUsedAt: new Date() }).where(eq(apiTokens.id, row.id));
  return { orgId: row.organizationId, tokenId: row.id, prefix: row.prefix, scopes: row.scopes };
}

export function apiActor(p: ApiPrincipal): Actor {
  // API calls act with Engineer-equivalent rights (write = evidence intake only).
  return { orgId: p.orgId, userId: null, role: p.scopes.includes("write") ? "ENGINEER" : "VIEWER", kind: "api", apiToken: p.prefix };
}
