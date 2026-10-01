import "server-only";
import { and, eq } from "drizzle-orm";
import { systemDb } from "../db/client";
import { memberships, organizations } from "../db/schema";
import { currentUser } from "./session";
import type { OrgContext } from "./guard";
import type { Actor } from "../services/core";

/** Route-handler variant of requireOrg: returns null instead of redirecting. */
export async function requireOrg(slug: string): Promise<OrgContext | null> {
  const user = await currentUser();
  if (!user || !/^[a-z0-9-]{3,48}$/.test(slug)) return null;
  const [row] = await systemDb()
    .select({ id: organizations.id, slug: organizations.slug, name: organizations.name, role: memberships.role, requireMfa: organizations.requireMfa })
    .from(organizations)
    .innerJoin(memberships, and(eq(memberships.organizationId, organizations.id), eq(memberships.userId, user.id)))
    .where(eq(organizations.slug, slug))
    .limit(1);
  if (!row || (row.requireMfa && !user.mfa)) return null;
  return { user, org: { id: row.id, slug: row.slug, name: row.name }, role: row.role };
}

export function actorFromCtx(ctx: OrgContext): Actor {
  return { orgId: ctx.org.id, userId: ctx.user.id, role: ctx.role, kind: "user" };
}
