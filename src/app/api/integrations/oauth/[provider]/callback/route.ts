import { NextResponse, type NextRequest } from "next/server";
import { and, eq } from "drizzle-orm";
import { currentUser } from "@/server/auth/session";
import { systemDb } from "@/server/db/client";
import { memberships, organizations } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { exchangeCode, oauthApp } from "@/server/oauth/apps";
import { createProvider } from "@/server/providers/registry";
import { ProviderError, type ProviderId } from "@/server/providers/types";
import { createSafeFetch } from "@/server/net/safe";
import { OAUTH_COOKIE, oauthRedirectUri, openState, saveOAuthConnection, staticCredential } from "@/server/services/oauth";
import { discoverNow } from "@/server/services/discovery";
import { log } from "@/server/log";

export const maxDuration = 60;

/** OAuth redirect target: exchanges the code, verifies the identity, saves and discovers. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ provider: string }> }) {
  const { provider } = await params;
  const q = req.nextUrl.searchParams;
  const user = await currentUser();
  if (!user) return NextResponse.redirect(new URL("/login", req.url));
  const state = openState(q.get("state"), req.cookies.get(OAUTH_COOKIE)?.value ?? null);
  const finish = (url: string) => {
    const res = NextResponse.redirect(new URL(url, req.url));
    res.cookies.delete({ name: OAUTH_COOKIE, path: "/api/integrations/oauth" });
    return res;
  };
  if (!state || state.user !== user.id || state.provider !== provider) return finish("/app?oauth_error=invalid_state");

  const [m] = await systemDb()
    .select({ role: memberships.role, slug: organizations.slug })
    .from(memberships)
    .innerJoin(organizations, eq(organizations.id, memberships.organizationId))
    .where(and(eq(memberships.organizationId, state.org), eq(memberships.userId, user.id)));
  if (!m || !can(m.role, "org.manage")) return finish("/app?oauth_error=forbidden");
  const settings = (reason: string) => finish(`/app/${m.slug}/settings?oauth_error=${encodeURIComponent(reason)}#integrations`);

  const app = oauthApp(provider);
  if (!app) return settings("not_configured");
  const denied = q.get("error");
  if (denied) return settings(denied === "access_denied" ? "denied" : "provider_error");
  const code = q.get("code");
  if (!code || code.length > 2000) return settings("missing_code");

  const fetchImpl = createSafeFetch();
  let connectionId: string;
  try {
    const tokens = await exchangeCode(app, code, oauthRedirectUri(provider), state.verifier, fetchImpl);
    const client = createProvider(provider as ProviderId, state.base, staticCredential(tokens.access), fetchImpl);
    const { account } = (await client.verify?.()) ?? { account: null };
    const saved = await saveOAuthConnection({ orgId: state.org, userId: user.id, role: m.role, kind: "user" }, { app, baseUrl: state.base, tokens, account, hooks: state.hooks });
    connectionId = saved.id;
  } catch (e) {
    log.warn("oauth.callback_failed", { provider, error: e instanceof Error ? e.message : String(e) });
    return settings(e instanceof ProviderError ? "authorization_failed" : "error");
  }
  const found = await discoverNow(state.org, connectionId);
  return finish(`/app/${m.slug}/repositories?connection=${connectionId}&connected=1${found.done ? "" : "&discovering=1"}`);
}
