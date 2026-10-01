import type { NextRequest } from "next/server";
import { eq } from "drizzle-orm";
import { systemDb } from "@/server/db/client";
import { ssoConnections } from "@/server/db/schema";
import { oidcIdentity, openSsoState, SSO_COOKIE, SsoError } from "@/server/auth/sso";
import { finishSso, ssoFailure } from "@/server/auth/sso-finish";

/** OIDC redirect URI (register exactly this URL at the identity provider). */
export async function GET(req: NextRequest) {
  const q = req.nextUrl.searchParams;
  const st = openSsoState(q.get("state"), req.cookies.get(SSO_COOKIE)?.value ?? null);
  if (!st) return ssoFailure(req, new SsoError("The sign-in expired or was started in another browser. Try again."));
  if (q.get("error")) return ssoFailure(req, new SsoError(`The identity provider returned: ${q.get("error_description") ?? q.get("error")}`));
  const code = q.get("code");
  if (!code || code.length > 4000) return ssoFailure(req, new SsoError("Missing authorization code."));
  const [conn] = await systemDb().select().from(ssoConnections).where(eq(ssoConnections.organizationId, st.org)).limit(1);
  if (!conn?.enabled || conn.protocol !== "oidc") return ssoFailure(req, new SsoError("SSO is not enabled for this organization."));
  try {
    return await finishSso(req, st.org, await oidcIdentity(conn, code, st), st.next);
  } catch (e) {
    return ssoFailure(req, e);
  }
}
