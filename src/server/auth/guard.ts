import "server-only";
import { cache } from "react";
import { notFound, redirect } from "next/navigation";
import { and, eq } from "drizzle-orm";
import { systemDb } from "../db/client";
import { memberships, organizations, type Role } from "../db/schema";
import { can, type Permission } from "../domain/roles";
import { currentUser, type SessionUser } from "./session";

export interface OrgContext {
  user: SessionUser;
  org: { id: string; slug: string; name: string; requireMfa?: boolean };
  role: Role;
}

export class ForbiddenError extends Error {
  constructor(message = "You do not have permission to do that.") {
    super(message);
  }
}

export async function requireUser(): Promise<SessionUser> {
  const user = await currentUser();
  if (!user) redirect("/login");
  return user;
}

/**
 * Resolves the organization from the URL slug and the session's membership.
 * Organization identity is never taken from client-supplied ids. Non-members get
 * a 404 so organization slugs cannot be enumerated.
 */
export const requireOrg = cache(async (slug: string): Promise<OrgContext> => {
  const user = await requireUser();
  if (!/^[a-z0-9-]{3,48}$/.test(slug)) notFound();
  const [row] = await systemDb()
    .select({ id: organizations.id, slug: organizations.slug, name: organizations.name, role: memberships.role, requireMfa: organizations.requireMfa })
    .from(organizations)
    .innerJoin(memberships, and(eq(memberships.organizationId, organizations.id), eq(memberships.userId, user.id)))
    .where(eq(organizations.slug, slug))
    .limit(1);
  if (!row) notFound();
  if (row.requireMfa && !user.mfa) redirect(`/app/account?mfa=required&org=${encodeURIComponent(row.slug)}`);
  return { user, org: { id: row.id, slug: row.slug, name: row.name, requireMfa: row.requireMfa }, role: row.role };
});

export function assertCan(ctx: OrgContext, permission: Permission) {
  if (!can(ctx.role, permission)) throw new ForbiddenError();
}

export async function userOrganizations(userId: string) {
  return systemDb()
    .select({ slug: organizations.slug, name: organizations.name, role: memberships.role, notifyEmail: memberships.notifyEmail })
    .from(memberships)
    .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
    .where(eq(memberships.userId, userId))
    .orderBy(organizations.name);
}
