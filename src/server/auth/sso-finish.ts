import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { createSession } from "./session";
import { resolveSsoUser, SSO_COOKIE, SsoError } from "./sso";
import { log } from "../log";

/** Completes an SSO sign-in: provisions/links the user, opens an SSO session, redirects. */
export async function finishSso(req: NextRequest, orgId: string, identity: { email: string; name: string | null; subject: string }, next: string) {
  try {
    const user = await resolveSsoUser(orgId, identity);
    await createSession(user.id, { method: "sso", ssoOrganizationId: orgId });
    const res = NextResponse.redirect(new URL(next, req.url), 303);
    res.cookies.delete({ name: SSO_COOKIE, path: "/api/sso" });
    return res;
  } catch (e) {
    return ssoFailure(req, e);
  }
}

export function ssoFailure(req: NextRequest, e: unknown) {
  const message = e instanceof SsoError ? e.message : "Single sign-on failed. The error has been logged.";
  if (!(e instanceof SsoError)) log.error("sso.failed", { error: e });
  else log.warn("sso.rejected", { reason: e.message });
  const res = NextResponse.redirect(new URL(`/sso?error=${encodeURIComponent(message.slice(0, 300))}`, req.url), 303);
  res.cookies.delete({ name: SSO_COOKIE, path: "/api/sso" });
  return res;
}
