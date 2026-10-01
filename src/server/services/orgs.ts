import { and, eq, sql } from "drizzle-orm";
import { systemDb, withOrg, type Db } from "../db/client";
import { memberships, organizations, users, type Role } from "../db/schema";
import { audit, ServiceError, slugify, type Actor } from "./core";
import { ROLES } from "../domain/roles";

export async function createOrganization(userId: string, name: string, db: Db = systemDb()) {
  const clean = name.trim();
  if (clean.length < 2 || clean.length > 120) throw new ServiceError("Organization name must be 2–120 characters.");
  let base = slugify(clean, 40);
  if (base.length < 3) base = `org-${base}`.slice(0, 40);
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
    await tx.execute(sql`set local role relaseal_app`);
    await tx.execute(sql`select set_config('app.org_id', ${org.id}, true)`);
    await audit(tx, { orgId: org.id, userId, role: "OWNER", kind: "user" }, "organization.created", "organization", org.id, { name: clean, slug });
    return org;
  });
}

export async function listMembers(orgId: string) {
  return systemDb()
    .select({ userId: users.id, name: users.name, email: users.email, role: memberships.role, since: memberships.createdAt })
    .from(memberships)
    .innerJoin(users, eq(users.id, memberships.userId))
    .where(eq(memberships.organizationId, orgId))
    .orderBy(users.name);
}

/** Adds an existing Relaseal user to the organization (pilot onboarding is manual). */
export async function addMember(actor: Actor, email: string, role: Role) {
  if (!ROLES.includes(role)) throw new ServiceError("Unknown role.");
  if (role === "OWNER" && actor.role !== "OWNER") throw new ServiceError("Only owners can add owners.", "forbidden");
  const db = systemDb();
  const [user] = await db.select({ id: users.id }).from(users).where(eq(users.emailNormalized, email.trim().toLowerCase())).limit(1);
  if (!user) throw new ServiceError("No Relaseal account uses that email. Ask them to sign up first.", "not_found");
  const inserted = await db.insert(memberships).values({ organizationId: actor.orgId, userId: user.id, role }).onConflictDoNothing().returning();
  if (!inserted.length) throw new ServiceError("That person is already a member.", "conflict");
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "member.added", "user", user.id, { role }));
}

export async function changeMemberRole(actor: Actor, userId: string, role: Role) {
  if (!ROLES.includes(role)) throw new ServiceError("Unknown role.");
  const db = systemDb();
  await db.transaction(async (tx) => {
    const [target] = await tx
      .select({ role: memberships.role })
      .from(memberships)
      .where(and(eq(memberships.organizationId, actor.orgId), eq(memberships.userId, userId)))
      .for("update");
    if (!target) throw new ServiceError("Member not found.", "not_found");
    if ((target.role === "OWNER" || role === "OWNER") && actor.role !== "OWNER")
      throw new ServiceError("Only owners can change owner roles.", "forbidden");
    if (target.role === "OWNER" && role !== "OWNER") {
      const owners = await tx
        .select({ n: sql<number>`count(*)::int` })
        .from(memberships)
        .where(and(eq(memberships.organizationId, actor.orgId), eq(memberships.role, "OWNER")));
      if (owners[0].n <= 1) throw new ServiceError("An organization needs at least one owner.", "conflict");
    }
    await tx.update(memberships).set({ role }).where(and(eq(memberships.organizationId, actor.orgId), eq(memberships.userId, userId)));
  });
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "member.role_changed", "user", userId, { role }));
}
