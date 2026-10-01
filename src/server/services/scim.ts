// SCIM 2.0 user provisioning (RFC 7643/7644) for Entra ID, Okta, Google and others.
// Users are scoped to the organization's verified SSO domains; owners are never changed
// through SCIM.
import "server-only";
import { randomBytes } from "node:crypto";
import { and, eq, isNull, sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { memberships, scimIdentities, scimTokens, ssoConnections, ssoDomains, users } from "../db/schema";
import { siteUrl } from "@/lib/site";
import { audit, systemActor } from "./core";
import { hashScimToken } from "./sso-admin";
import { emailDomain } from "../auth/sso";
import { assertWithinPlan, orgEntitlements } from "./billing";

export class ScimError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly scimType?: string,
  ) {
    super(message);
  }
}

type J = Record<string, unknown>;
const ROLES = ["ADMIN", "ENGINEER", "SECURITY", "VIEWER"] as const;
type ScimRole = (typeof ROLES)[number];

export async function authenticateScim(authorization: string | null): Promise<string | null> {
  const m = /^Bearer\s+(scim_[0-9a-f]{8}_[A-Za-z0-9_-]{32})$/.exec(authorization ?? "");
  if (!m) return null;
  const db = systemDb();
  const [t] = await db.select().from(scimTokens).where(and(eq(scimTokens.tokenHash, hashScimToken(m[1])), isNull(scimTokens.revokedAt))).limit(1);
  if (!t) return null;
  if (!(await orgEntitlements(t.organizationId)).limits.scim) throw new ScimError(403, "SCIM is not included in this organization's plan.");
  if (!t.lastUsedAt || Date.now() - t.lastUsedAt.getTime() > 600_000) await db.update(scimTokens).set({ lastUsedAt: new Date() }).where(eq(scimTokens.id, t.id));
  return t.organizationId;
}

const location = (id: string) => `${siteUrl()}/api/scim/v2/Users/${id}`;

interface Row {
  id: string;
  email: string;
  name: string;
  createdAt: Date;
  role: string | null;
  externalId: string | null;
  active: boolean | null;
}

function toResource(r: Row): J {
  return {
    schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
    id: r.id,
    ...(r.externalId ? { externalId: r.externalId } : {}),
    userName: r.email,
    name: { formatted: r.name },
    displayName: r.name,
    emails: [{ value: r.email, primary: true, type: "work" }],
    active: Boolean(r.role) && r.active !== false,
    ...(r.role ? { roles: [{ value: r.role.toLowerCase(), primary: true }] } : {}),
    meta: { resourceType: "User", created: new Date(r.createdAt).toISOString(), location: location(r.id) },
  };
}

async function rows(orgId: string, where?: ReturnType<typeof sql>) {
  return (await systemDb().execute(sql`
    select u.id, u.email, u.name, u.created_at as "createdAt", m.role, s.external_id as "externalId", s.active
    from relaseal.users u
    left join relaseal.memberships m on m.user_id = u.id and m.organization_id = ${orgId}
    left join relaseal.scim_identities s on s.user_id = u.id and s.organization_id = ${orgId}
    where (m.user_id is not null or s.user_id is not null) ${where ? sql`and ${where}` : sql``}
    order by u.created_at`)) as unknown as Row[];
}

/** GET /Users with the filters IdPs use: userName eq, externalId eq, emails.value eq. */
export async function listUsers(orgId: string, filter: string | null, startIndex: number, count: number) {
  let where: ReturnType<typeof sql> | undefined;
  if (filter) {
    const m = /^\s*(userName|externalId|emails\.value|emails\[type eq "work"\]\.value)\s+eq\s+"([^"]{1,320})"\s*$/i.exec(filter);
    if (!m) throw new ScimError(400, "Unsupported filter.", "invalidFilter");
    where = m[1].toLowerCase() === "externalid" ? sql`s.external_id = ${m[2]}` : sql`u.email_normalized = ${m[2].toLowerCase()}`;
  }
  const all = await rows(orgId, where);
  const start = Math.max(1, startIndex || 1);
  const size = Math.min(Math.max(0, Number.isFinite(count) ? count : 100), 200);
  return {
    schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
    totalResults: all.length,
    startIndex: start,
    itemsPerPage: Math.min(size, Math.max(0, all.length - start + 1)),
    Resources: all.slice(start - 1, start - 1 + size).map(toResource),
  };
}

export async function getUser(orgId: string, id: string) {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw new ScimError(404, "User not found.");
  const [r] = await rows(orgId, sql`u.id = ${id}`);
  if (!r) throw new ScimError(404, "User not found.");
  return toResource(r);
}

function roleFrom(body: J, fallback: ScimRole): ScimRole {
  const roles = Array.isArray(body.roles) ? (body.roles as J[]) : [];
  const v = String(roles.find((r) => r.primary)?.value ?? roles[0]?.value ?? "").toUpperCase();
  return ROLES.find((r) => r === v) ?? fallback;
}

function emailFrom(body: J): string {
  const emails = Array.isArray(body.emails) ? (body.emails as J[]) : [];
  const v = String(body.userName ?? emails.find((e) => e.primary)?.value ?? emails[0]?.value ?? "").trim().toLowerCase();
  if (!/^[^@\s]{1,64}@[^@\s]{1,250}\.[a-z]{2,}$/.test(v)) throw new ScimError(400, "userName must be the user's email address.", "invalidValue");
  return v;
}

const nameFrom = (body: J, email: string) => {
  const n = (body.name ?? {}) as J;
  const v = String(body.displayName ?? n.formatted ?? [n.givenName, n.familyName].filter(Boolean).join(" ") ?? "").trim();
  return (v || email.split("@")[0]).slice(0, 120);
};

async function orgPolicy(orgId: string) {
  const db = systemDb();
  const domains = (await db.select({ d: ssoDomains.domain }).from(ssoDomains).where(and(eq(ssoDomains.organizationId, orgId), sql`${ssoDomains.verifiedAt} is not null`))).map((x) => x.d);
  const [conn] = await db.select({ role: ssoConnections.defaultRole }).from(ssoConnections).where(eq(ssoConnections.organizationId, orgId)).limit(1);
  return { domains, defaultRole: (conn?.role ?? "VIEWER") as ScimRole };
}

async function apply(orgId: string, userId: string, state: { active: boolean; role?: ScimRole; externalId?: string | null; name?: string }) {
  const db = systemDb();
  const [m] = await db.select().from(memberships).where(and(eq(memberships.organizationId, orgId), eq(memberships.userId, userId))).limit(1);
  if (m?.role === "OWNER") {
    // Owners keep their role; only deactivation is refused (it would lock the organization out).
    if (!state.active) throw new ScimError(403, "Organization owners are managed in Relaseal, not through SCIM.", "mutability");
  } else if (state.active) {
    if (!m) {
      await assertWithinPlan(orgId, "members").catch((e: Error) => {
        throw new ScimError(403, e.message);
      });
      await db.insert(memberships).values({ organizationId: orgId, userId, role: state.role ?? "VIEWER" });
    }
    else if (state.role && state.role !== m.role) await db.update(memberships).set({ role: state.role }).where(and(eq(memberships.organizationId, orgId), eq(memberships.userId, userId)));
  } else if (m) {
    await db.delete(memberships).where(and(eq(memberships.organizationId, orgId), eq(memberships.userId, userId)));
  }
  if (state.name) await db.update(users).set({ name: state.name }).where(and(eq(users.id, userId), eq(users.authSource, "sso")));
  await db
    .insert(scimIdentities)
    .values({ organizationId: orgId, userId, externalId: state.externalId ?? null, active: state.active })
    .onConflictDoUpdate({ target: [scimIdentities.organizationId, scimIdentities.userId], set: { active: state.active, updatedAt: new Date(), ...(state.externalId !== undefined ? { externalId: state.externalId } : {}) } });
  await withOrg(orgId, (tx) => audit(tx, { ...systemActor(orgId), kind: "provider" }, state.active ? "scim.user_provisioned" : "scim.user_deprovisioned", "user", userId, { role: state.role ?? null }));
}

export async function createUser(orgId: string, body: J) {
  const email = emailFrom(body);
  const policy = await orgPolicy(orgId);
  if (!policy.domains.includes(emailDomain(email))) throw new ScimError(400, `${email} is not in a domain this organization verified.`, "invalidValue");
  const db = systemDb();
  let [user] = await db.select().from(users).where(eq(users.emailNormalized, email)).limit(1);
  if (user) {
    const [existing] = await rows(orgId, sql`u.id = ${user.id}`);
    if (existing?.role) throw new ScimError(409, "User already exists.", "uniqueness");
  } else {
    [user] = await db
      .insert(users)
      .values({ email, emailNormalized: email, name: nameFrom(body, email), passwordHash: `sso$${randomBytes(24).toString("base64url")}`, authSource: "sso" })
      .returning();
  }
  await apply(orgId, user.id, { active: body.active !== false, role: roleFrom(body, policy.defaultRole), externalId: body.externalId ? String(body.externalId).slice(0, 300) : null });
  return getUser(orgId, user.id);
}

export async function replaceUser(orgId: string, id: string, body: J) {
  await getUser(orgId, id);
  const policy = await orgPolicy(orgId);
  await apply(orgId, id, { active: body.active !== false, role: roleFrom(body, policy.defaultRole), externalId: body.externalId !== undefined ? String(body.externalId ?? "").slice(0, 300) || null : undefined, name: nameFrom(body, String(body.userName ?? "")) });
  return getUser(orgId, id);
}

/** PATCH with the operation shapes Entra ID and Okta send. */
export async function patchUser(orgId: string, id: string, body: J) {
  const current = await getUser(orgId, id);
  const ops = Array.isArray(body.Operations) ? (body.Operations as J[]) : [];
  if (!ops.length) throw new ScimError(400, "No operations.", "invalidSyntax");
  let active = current.active as boolean;
  let role: ScimRole | undefined;
  let externalId: string | null | undefined;
  let name: string | undefined;
  const set = (path: string, value: unknown) => {
    const p = path.toLowerCase();
    if (p === "active") active = value === true || String(value).toLowerCase() === "true";
    else if (p === "externalid") externalId = value ? String(value).slice(0, 300) : null;
    else if (p === "displayname" || p === "name.formatted") name = String(value ?? "").slice(0, 120) || undefined;
    else if (p.startsWith("roles")) role = roleFrom({ roles: Array.isArray(value) ? value : [{ value }] }, (current.roles as J[] | undefined)?.[0]?.value?.toString().toUpperCase() as ScimRole);
  };
  for (const op of ops) {
    const kind = String(op.op ?? "").toLowerCase();
    if (!["replace", "add", "remove"].includes(kind)) throw new ScimError(400, `Unsupported op ${op.op}.`, "invalidSyntax");
    if (op.path) set(String(op.path), kind === "remove" ? null : op.value);
    else if (op.value && typeof op.value === "object") for (const [k, v] of Object.entries(op.value as J)) set(k, v);
  }
  await apply(orgId, id, { active, role, externalId, name });
  return getUser(orgId, id);
}

export async function deleteUser(orgId: string, id: string) {
  await getUser(orgId, id);
  await apply(orgId, id, { active: false });
}

export const SERVICE_PROVIDER_CONFIG = {
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
  patch: { supported: true },
  bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
  filter: { supported: true, maxResults: 200 },
  changePassword: { supported: false },
  sort: { supported: false },
  etag: { supported: false },
  authenticationSchemes: [{ type: "oauthbearertoken", name: "Bearer token", description: "Token created in Relaseal settings (SSO → SCIM)", primary: true }],
};
