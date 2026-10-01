import type { NextRequest } from "next/server";
import { openSsoState, samlIdentity, ssoConnectionForSlug, SSO_COOKIE, SsoError } from "@/server/auth/sso";
import { finishSso, ssoFailure } from "@/server/auth/sso-finish";

/** SAML Assertion Consumer Service (HTTP-POST binding). */
export async function POST(req: NextRequest, { params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  const row = /^[a-z0-9-]{2,80}$/.test(slug) ? await ssoConnectionForSlug(slug) : null;
  if (!row || row.conn.protocol !== "saml") return ssoFailure(req, new SsoError("SAML is not enabled for this organization."));
  if (Number(req.headers.get("content-length") ?? 0) > 1024 * 1024) return ssoFailure(req, new SsoError("SAML response too large."));
  const form = await req.formData();
  const samlResponse = form.get("SAMLResponse");
  const relay = form.get("RelayState");
  // Bound to the browser that started the sign-in (IdP-initiated sign-in is not accepted).
  const st = openSsoState(typeof relay === "string" ? relay : null, req.cookies.get(SSO_COOKIE)?.value ?? null);
  if (!st || st.org !== row.conn.organizationId) return ssoFailure(req, new SsoError("Start the sign-in from Relaseal (IdP-initiated sign-in is not accepted)."));
  if (typeof samlResponse !== "string" || !samlResponse) return ssoFailure(req, new SsoError("Missing SAMLResponse."));
  try {
    return await finishSso(req, row.conn.organizationId, await samlIdentity(slug, row.conn, samlResponse), st.next);
  } catch (e) {
    return ssoFailure(req, e);
  }
}
