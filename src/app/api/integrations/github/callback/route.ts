import { NextResponse, type NextRequest } from "next/server";
import { eq } from "drizzle-orm";
import { currentUser } from "@/server/auth/session";
import { systemDb } from "@/server/db/client";
import { memberships, organizations } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { env, githubAppConfigured } from "@/server/env";
import { userCanAccessInstallation } from "@/server/providers/github/app";
import { saveInstallation, verifyState } from "@/server/services/github-app";
import { log } from "@/server/log";
import { and } from "drizzle-orm";

/** GitHub App "Setup URL". Requires "Request user authorization (OAuth) during installation". */
export async function GET(req: NextRequest) {
  const fail = (reason: string) => NextResponse.redirect(new URL(`/app?github=${encodeURIComponent(reason)}`, req.url));
  if (!githubAppConfigured()) return fail("not_configured");
  const user = await currentUser();
  if (!user) return NextResponse.redirect(new URL("/login", req.url));
  const p = req.nextUrl.searchParams;
  const state = verifyState(p.get("state"));
  const installationId = Number(p.get("installation_id"));
  const code = p.get("code");
  if (!state || state.user !== user.id) return fail("invalid_state");
  if (!Number.isSafeInteger(installationId) || installationId <= 0 || !code) return fail("missing_installation");

  const [m] = await systemDb()
    .select({ role: memberships.role, slug: organizations.slug })
    .from(memberships)
    .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
    .where(and(eq(memberships.organizationId, state.org), eq(memberships.userId, user.id)));
  if (!m || !can(m.role, "org.manage")) return fail("forbidden");

  const e = env();
  const check = await userCanAccessInstallation({ clientId: e.GITHUB_APP_CLIENT_ID!, clientSecret: e.GITHUB_APP_CLIENT_SECRET! }, code, installationId);
  if (!check.ok) {
    log.warn("github.install_rejected", { installationId, userId: user.id, reason: check.reason });
    return fail("installation_not_accessible");
  }
  try {
    await saveInstallation({ orgId: state.org, userId: user.id, role: m.role, kind: "user" }, installationId, check.account);
  } catch (err) {
    log.warn("github.install_conflict", { installationId, error: err });
    return fail("installation_linked_elsewhere");
  }
  return NextResponse.redirect(new URL(`/app/${m.slug}/settings?github=connected`, req.url));
}
