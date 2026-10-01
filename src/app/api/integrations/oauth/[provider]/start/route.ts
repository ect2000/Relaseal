import { NextResponse, type NextRequest } from "next/server";
import { and, eq } from "drizzle-orm";
import { currentUser } from "@/server/auth/session";
import { systemDb } from "@/server/db/client";
import { memberships, organizations } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { buildAuthorizeUrl, oauthApp, pkcePair } from "@/server/oauth/apps";
import { assertOAuthBase, OAUTH_COOKIE, oauthRedirectUri, sealState } from "@/server/services/oauth";
import { ServiceError } from "@/server/services/core";

/** Starts "Connect with GitLab/Bitbucket/Azure DevOps/Gitea". Admins only. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ provider: string }> }) {
  const { provider } = await params;
  const q = req.nextUrl.searchParams;
  const slug = q.get("org") ?? "";
  const back = (reason: string) => NextResponse.redirect(new URL(`/app/${encodeURIComponent(slug)}/settings?oauth_error=${encodeURIComponent(reason)}#integrations`, req.url));
  // Only from Relaseal's own pages (a cross-site link must not start a connection silently).
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return back("forbidden");
  const user = await currentUser();
  if (!user) return NextResponse.redirect(new URL("/login", req.url));
  const app = oauthApp(provider);
  if (!app || !/^[a-z0-9-]{2,80}$/.test(slug)) return back("not_configured");
  const [m] = await systemDb()
    .select({ role: memberships.role, orgId: organizations.id })
    .from(memberships)
    .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
    .where(and(eq(organizations.slug, slug), eq(memberships.userId, user.id)));
  if (!m || !can(m.role, "org.manage")) return back("forbidden");
  let base: string;
  try {
    base = app.baseUrl ?? assertOAuthBase(provider, q.get("org_url") ?? "");
  } catch (e) {
    return back(e instanceof ServiceError ? "invalid_org_url" : "error");
  }
  const hooks = q.get("hooks") === "1";
  const { verifier, challenge } = pkcePair();
  const { state, nonce } = sealState({ org: m.orgId, user: user.id, provider, base, hooks, verifier });
  const res = NextResponse.redirect(buildAuthorizeUrl(app, { state, redirectUri: oauthRedirectUri(provider), challenge, hooks }));
  res.cookies.set(OAUTH_COOKIE, nonce, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/api/integrations/oauth",
    maxAge: 600,
  });
  return res;
}
