import { NextResponse, type NextRequest } from "next/server";
import { productConfigured } from "@/server/env";
import { oidcAuthorizeUrl, samlClient, sealSsoState, ssoConnectionForSlug, SSO_COOKIE, SsoError } from "@/server/auth/sso";
import { log } from "@/server/log";

const safeNext = (v: string | null) => (v && /^\/app(\/[A-Za-z0-9/_\-?=&.%]*)?$/.test(v) && !v.startsWith("//") ? v : "/app");

/** Starts SSO for an organization: /api/sso/start?org=<slug>&next=/app/... */
export async function GET(req: NextRequest) {
  if (!productConfigured()) return NextResponse.json({ error: "not_configured" }, { status: 503 });
  const slug = req.nextUrl.searchParams.get("org") ?? "";
  const back = (reason: string) => NextResponse.redirect(new URL(`/sso?error=${encodeURIComponent(reason)}`, req.url));
  if (!/^[a-z0-9-]{2,80}$/.test(slug)) return back("unknown");
  const row = await ssoConnectionForSlug(slug);
  if (!row) return back("unknown");
  const { state, nonce, verifier } = sealSsoState(row.conn.organizationId, safeNext(req.nextUrl.searchParams.get("next")));
  try {
    let target: string;
    let crossSitePost = false;
    if (row.conn.protocol === "oidc") target = await oidcAuthorizeUrl(row.conn, state, nonce, verifier);
    else {
      target = await samlClient(slug, row.conn).getAuthorizeUrlAsync(state, undefined, {});
      crossSitePost = true;
    }
    const res = NextResponse.redirect(target);
    const secure = process.env.NODE_ENV === "production";
    // SAML responses arrive as a cross-site POST, which only carries SameSite=None cookies.
    res.cookies.set(SSO_COOKIE, nonce, { httpOnly: true, secure, sameSite: crossSitePost && secure ? "none" : "lax", path: "/api/sso", maxAge: 600 });
    return res;
  } catch (e) {
    log.warn("sso.start_failed", { slug, error: e instanceof Error ? e.message : String(e) });
    return back(e instanceof SsoError ? "config" : "error");
  }
}
