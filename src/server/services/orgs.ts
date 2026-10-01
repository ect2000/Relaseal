import { and, desc, eq, gt, isNull, sql } from "drizzle-orm";
import { systemDb, withOrg, type Db } from "../db/client";
import { invitations, memberships, organizations, subscriptions, users, type Role } from "../db/schema";
import { assertWithinPlan } from "./billing";
import { audit, ServiceError, slugify, type Actor } from "./core";
import { ROLES } from "../domain/roles";

/** Slugs that collide with static routes under /app. */
const RESERVED_SLUGS = new Set(["account", "new", "api", "admin", "settings", "login", "signup"]);

export async function createOrganization(userId: string, name: string, db: Db = systemDb()) {
  const clean = name.trim();
  if (clean.length < 2 || clean.length > 120) throw new ServiceError("Organization name must be 2–120 characters.");
  let base = slugify(clean, 40);
  if (base.length < 3 || RESERVED_SLUGS.has(base)) base = `org-${base}`.slice(0, 40);
  return db.transaction(async (tx) => {
    let slug = base;
    for (let i = 2; ; i++) {
      const taken = await tx.select({ id: organizations.id }).from(organizations).where(eq(organizations.slug, slug)).limit(1);
      if (!taken.length) break;
      slug = `${base}-${i}`;
      if (i > 50) throw new ServiceError("Could not allocate an organization slug.", "conflict");
    }
    const [org] = await tx.insert(organizations).values({ slug, name: clean }).returning();
    await tx.insert(memberships).values({ organizationId: org.id, userId, role: "OWNER" });
    await tx.insert(subscriptions).values({ organizationId: org.id, plan: "trial", status: "trialing", trialEndsAt: new Date(Date.now() + 30 * 86_400_000) }).onConflictDoNothing();
    await tx.execute(sql`set local role relaseal_app`);
    await tx.execute(sql`select set_config('app.org_id', ${org.id}, true)`);
    await audit(tx, { orgId: org.id, userId, role: "OWNER", kind: "user" }, "organization.created", "organization", org.id, { name: clean, slug });
    return org;
  });
}

/** Turns the organization-wide MFA requirement on or off (admins with MFA only, to avoid lock-out). */
export async function setRequireMfa(actor: Actor, actorHasMfa: boolean, value: boolean) {
  if (value && !actorHasMfa) throw new ServiceError("Turn on two-factor authentication for your own account first.", "conflict");
  await systemDb().update(organizations).set({ requireMfa: value }).where(eq(organizations.id, actor.orgId));
  await withOrg(actor.orgId, (tx) => audit(tx, actor, value ? "org.mfa_required" : "org.mfa_optional", "organization", actor.orgId));
}

export async function listMembers(orgId: string) {
  return systemDb()
    .select({ userId: users.id, name: users.name, email: users.email, role: memberships.role, since: memberships.createdAt, mfa: users.totpEnabledAt })
    .from(memberships)
    .innerJoin(users, eq(users.id, memberships.userId))
    .where(eq(memberships.organizationId, orgId))
    .orderBy(users.name);
}

/**
 * Invites a person by email. Nothing is revealed about whether an account exists; the
 * invitee sees the invitation after signing in with that email and must accept it.
 */
export async function inviteMember(actor: Actor, email: string, role: Role) {
  await assertWithinPlan(actor.orgId, "members");
  if (!ROLES.includes(role)) throw new ServiceError("Unknown role.");
  if (role === "OWNER" && actor.role !== "OWNER") throw new ServiceError("Only owners can invite owners.", "forbidden");
  const normalized = email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized) || normalized.length > 254) throw new ServiceError("Enter a valid email address.");
  const db = systemDb();
  const [{ n }] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(invitations)
    .where(and(eq(invitations.organizationId, actor.orgId), sql`${invitations.createdAt} > now() - interval '1 day'`));
  if (n >= 50) throw new ServiceError("Invitation limit reached for today.", "conflict");
  const [inv] = await db
    .insert(invitations)
    .values({ organizationId: actor.orgId, emailNormalized: normalized, role, invitedBy: actor.userId! })
    .onConflictDoNothing()
    .returning({ id: invitations.id });
  if (!inv) throw new ServiceError("An open invitation for that email already exists.", "conflict");
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "member.invited", "invitation", inv.id, { role }));
}

export async function listOrgInvitations(orgId: string) {
  return systemDb()
    .select()
    .from(invitations)
    .where(and(eq(invitations.organizationId, orgId), isNull(invitations.acceptedAt), isNull(invitations.revokedAt), gt(invitations.expiresAt, new Date())))
    .orderBy(desc(invitations.createdAt));
}

export async function revokeInvitation(actor: Actor, invitationId: string) {
  const rows = await systemDb()
    .update(invitations)
    .set({ revokedAt: new Date() })
    .where(and(eq(invitations.id, invitationId), eq(invitations.organizationId, actor.orgId), isNull(invitations.acceptedAt)))
    .returning({ id: invitations.id });
  if (!rows.length) throw new ServiceError("Invitation not found.", "not_found");
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "member.invitation_revoked", "invitation", invitationId));
}

export async function pendingInvitationsFor(email: string) {
  return systemDb()
    .select({ id: invitations.id, role: invitations.role, orgName: organizations.name, expiresAt: invitations.expiresAt })
    .from(invitations)
    .innerJoin(organizations, eq(organizations.id, invitations.organizationId))
    .where(
      and(eq(invitations.emailNormalized, email.trim().toLowerCase()), isNull(invitations.acceptedAt), isNull(invitations.revokedAt), gt(invitations.expiresAt, new Date())),
    );
}

export async function acceptInvitation(user: { id: string; email: string }, invitationId: string) {
  const db = systemDb();
  const org = await db.transaction(async (tx) => {
    const [inv] = await tx
      .select()
      .from(invitations)
      .where(
        and(
          eq(invitations.id, invitationId),
          eq(invitations.emailNormalized, user.email.trim().toLowerCase()),
          isNull(invitations.acceptedAt),
          isNull(invitations.revokedAt),
          gt(invitations.expiresAt, new Date()),
        ),
      )
      .for("update");
    if (!inv) throw new ServiceError("Invitation not found or expired.", "not_found");
    await tx.insert(memberships).values({ organizationId: inv.organizationId, userId: user.id, role: inv.role }).onConflictDoNothing();
    await tx.update(invitations).set({ acceptedAt: new Date() }).where(eq(invitations.id, inv.id));
    const [o] = await tx.select().from(organizations).where(eq(organizations.id, inv.organizationId));
    return { org: o, role: inv.role, invitationId: inv.id };
  });
  await withOrg(org.org.id, (tx) =>
    audit(tx, { orgId: org.org.id, userId: user.id, role: org.role, kind: "user" }, "member.joined", "invitation", org.invitationId, { role: org.role }),
  );
  return org.org;
}

export async function changeMemberRole(actor: Actor, userId: string, role: Role) {
  if (!ROLES.includes(role)) throw new ServiceError("Unknown role.");
  const db = systemDb();
  await db.transaction(async (tx) => {
    // Lock every membership row of the organization so concurrent demotions serialise.
    const rows = await tx
      .select({ userId: memberships.userId, role: memberships.role })
      .from(memberships)
      .where(eq(memberships.organizationId, actor.orgId))
      .for("update");
    const target = rows.find((r) => r.userId === userId);
    if (!target) throw new ServiceError("Member not found.", "not_found");
    if ((target.role === "OWNER" || role === "OWNER") && actor.role !== "OWNER")
      throw new ServiceError("Only owners can change owner roles.", "forbidden");
    if (target.role === "OWNER" && role !== "OWNER") {
      if (rows.filter((r) => r.role === "OWNER").length <= 1) throw new ServiceError("An organization needs at least one owner.", "conflict");
    }
    await tx.update(memberships).set({ role }).where(and(eq(memberships.organizationId, actor.orgId), eq(memberships.userId, userId)));
  });
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "member.role_changed", "user", userId, { role }));
}
