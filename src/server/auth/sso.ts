// Enterprise single sign-on: OIDC (authorization code + PKCE, id_token verified with the
// IdP's JWKS) and SAML 2.0 (signed assertions, replay-protected). SSO signs in only
// users whose email domain the organization verified (DNS TXT); otherwise an IdP could
// assert any address and take over accounts of other organizations.
import "server-only";
import { randomBytes, createHash } from "node:crypto";
import { and, eq, isNotNull, lt, sql } from "drizzle-orm";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";
import { SAML, ValidateInResponseTo, type Profile } from "@node-saml/node-saml";
import { systemDb, withOrg } from "../db/client";
import { memberships, organizations, scimIdentities, ssoAssertions, ssoConnections, ssoDomains, users } from "../db/schema";
import { appSecret } from "../env";
import { open, seal } from "../crypto";
import { createSafeFetch, validateBaseUrl } from "../net/safe";
import { siteUrl } from "@/lib/site";
import { audit, systemActor } from "../services/core";
import { assertWithinPlan } from "../services/billing";
import { log } from "../log";

export class SsoError extends Error {}

export const SSO_COOKIE = "rs_sso";

export interface SsoState {
  org: string;
  nonce: string;
  verifier: string;
  next: string;
  exp: number;
}

export function sealSsoState(org: string, next: string) {
  const nonce = randomBytes(16).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const state = seal(JSON.stringify({ org, nonce, verifier, next, exp: Date.now() + 10 * 60_000 } satisfies SsoState), `${appSecret()}:sso-state`);
  return { state, nonce, verifier };
}

export function openSsoState(state: string | null, nonce: string | null): SsoState | null {
  if (!state || !nonce || state.length > 4000) return null;
  try {
    const s = JSON.parse(open(state, `${appSecret()}:sso-state`)) as SsoState;
    return s.exp > Date.now() && s.nonce === nonce ? s : null;
  } catch {
    return null;
  }
}

export const emailDomain = (email: string) => email.toLowerCase().split("@")[1] ?? "";

/** The organization whose verified domain covers this email and has SSO enabled. */
export async function ssoForEmail(email: string) {
  const domain = emailDomain(email);
  if (!domain) return null;
  const [row] = await systemDb()
    .select({ orgId: ssoConnections.organizationId, slug: organizations.slug, protocol: ssoConnections.protocol, enforce: ssoConnections.enforce })
    .from(ssoDomains)
    .innerJoin(ssoConnections, eq(ssoConnections.organizationId, ssoDomains.organizationId))
    .innerJoin(organizations, eq(organizations.id, ssoDomains.organizationId))
    .where(and(eq(ssoDomains.domain, domain), isNotNull(ssoDomains.verifiedAt), eq(ssoConnections.enabled, true)))
    .limit(1);
  return row ?? null;
}

export async function ssoConnectionForSlug(slug: string) {
  const [row] = await systemDb()
    .select({ conn: ssoConnections, slug: organizations.slug, name: organizations.name })
    .from(ssoConnections)
    .innerJoin(organizations, eq(organizations.id, ssoConnections.organizationId))
    .where(and(eq(organizations.slug, slug), eq(ssoConnections.enabled, true)))
    .limit(1);
  return row ?? null;
}

async function verifiedDomains(orgId: string) {
  return (await systemDb().select({ domain: ssoDomains.domain }).from(ssoDomains).where(and(eq(ssoDomains.organizationId, orgId), isNotNull(ssoDomains.verifiedAt)))).map((d) => d.domain);
}

// ───────────────────────── OIDC ─────────────────────────

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  token_endpoint_auth_methods_supported?: string[];
}
const discoveryCache = new Map<string, { at: number; d: Discovery }>();

export async function oidcDiscovery(issuer: string, fetchImpl: typeof fetch = createSafeFetch()): Promise<Discovery> {
  const base = validateBaseUrl(issuer).toString().replace(/\/+$/, "");
  const cached = discoveryCache.get(base);
  if (cached && Date.now() - cached.at < 3600_000) return cached.d;
  const res = await fetchImpl(`${base}/.well-known/openid-configuration`, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(10000), redirect: "manual" });
  if (!res.ok) throw new SsoError(`The identity provider's discovery document is not available (${res.status}).`);
  const d = (await res.json()) as Discovery;
  for (const k of ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const) if (!/^https:\/\//.test(d[k] ?? "")) throw new SsoError(`Discovery document has no https ${k}.`);
  discoveryCache.set(base, { at: Date.now(), d });
  return d;
}

export const oidcRedirectUri = () => `${siteUrl()}/api/sso/oidc/callback`;

export async function oidcAuthorizeUrl(conn: { issuer: string | null; clientId: string | null }, state: string, nonce: string, verifier: string) {
  if (!conn.issuer || !conn.clientId) throw new SsoError("OIDC is not fully configured.");
  const d = await oidcDiscovery(conn.issuer);
  const u = new URL(d.authorization_endpoint);
  u.searchParams.set("response_type", "code");
  u.searchParams.set("client_id", conn.clientId);
  u.searchParams.set("redirect_uri", oidcRedirectUri());
  u.searchParams.set("scope", "openid email profile");
  u.searchParams.set("state", state);
  u.searchParams.set("nonce", nonce);
  u.searchParams.set("code_challenge", createHash("sha256").update(verifier).digest("base64url"));
  u.searchParams.set("code_challenge_method", "S256");
  return u.toString();
}

export async function oidcIdentity(
  conn: { issuer: string | null; clientId: string | null; clientSecretEnc: string | null },
  code: string,
  st: SsoState,
  fetchImpl: typeof fetch = createSafeFetch(),
): Promise<{ email: string; name: string | null; subject: string }> {
  if (!conn.issuer || !conn.clientId || !conn.clientSecretEnc) throw new SsoError("OIDC is not fully configured.");
  const d = await oidcDiscovery(conn.issuer, fetchImpl);
  const secret = open(conn.clientSecretEnc, appSecret());
  const basic = !(d.token_endpoint_auth_methods_supported ?? ["client_secret_basic"]).includes("client_secret_post");
  const body = new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: oidcRedirectUri(), code_verifier: st.verifier });
  if (!basic) {
    body.set("client_id", conn.clientId);
    body.set("client_secret", secret);
  }
  const res = await fetchImpl(d.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json", ...(basic ? { Authorization: `Basic ${Buffer.from(`${encodeURIComponent(conn.clientId)}:${encodeURIComponent(secret)}`).toString("base64")}` } : {}) },
    body: body.toString(),
    signal: AbortSignal.timeout(15000),
    redirect: "manual",
  });
  const tokens = (await res.json().catch(() => ({}))) as { id_token?: string; error?: string };
  if (!res.ok || !tokens.id_token) throw new SsoError(`The identity provider refused the sign-in (${tokens.error ?? res.status}).`);
  const jwksRes = await fetchImpl(d.jwks_uri, { headers: { Accept: "application/json" }, signal: AbortSignal.timeout(10000), redirect: "manual" });
  if (!jwksRes.ok) throw new SsoError("The identity provider's signing keys are not available.");
  const jwks = createLocalJWKSet((await jwksRes.json()) as JSONWebKeySet);
  const { payload } = await jwtVerify(tokens.id_token, jwks, { issuer: d.issuer, audience: conn.clientId, clockTolerance: 120 }).catch((e: Error) => {
    throw new SsoError(`The identity token is not valid: ${e.message}`);
  });
  if (payload.nonce !== st.nonce) throw new SsoError("The identity token does not belong to this sign-in.");
  if (payload.email_verified === false) throw new SsoError("The identity provider reports the email as unverified.");
  const email = [payload.email, payload.preferred_username, payload.upn].find((v): v is string => typeof v === "string" && v.includes("@"));
  if (!email) throw new SsoError("The identity provider did not return an email address.");
  return { email: email.toLowerCase(), name: typeof payload.name === "string" ? payload.name : null, subject: String(payload.sub) };
}

// ───────────────────────── SAML ─────────────────────────

export const samlSpEntityId = (slug: string) => `${siteUrl()}/api/sso/saml/${slug}/metadata`;
export const samlAcsUrl = (slug: string) => `${siteUrl()}/api/sso/saml/${slug}/acs`;

export function samlClient(slug: string, conn: { idpEntryPoint: string | null; idpCertificate: string | null; idpIssuer: string | null }) {
  if (!conn.idpEntryPoint || !conn.idpCertificate) throw new SsoError("SAML is not fully configured.");
  return new SAML({
    entryPoint: conn.idpEntryPoint,
    issuer: samlSpEntityId(slug),
    callbackUrl: samlAcsUrl(slug),
    audience: samlSpEntityId(slug),
    idpCert: conn.idpCertificate,
    idpIssuer: conn.idpIssuer ?? undefined,
    wantAssertionsSigned: true,
    wantAuthnResponseSigned: false,
    signatureAlgorithm: "sha256",
    // InResponseTo needs shared state; requests are bound by the sealed RelayState + cookie instead.
    validateInResponseTo: ValidateInResponseTo.never,
    acceptedClockSkewMs: 120_000,
    identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    disableRequestedAuthnContext: true,
  });
}

/** Rejects a replayed assertion (IDs remembered until they expire). */
async function firstUseOfAssertion(id: string) {
  const db = systemDb();
  await db.delete(ssoAssertions).where(lt(ssoAssertions.expiresAt, new Date()));
  const rows = await db.insert(ssoAssertions).values({ id: id.slice(0, 300), expiresAt: new Date(Date.now() + 24 * 3600_000) }).onConflictDoNothing().returning();
  return rows.length > 0;
}

export async function samlIdentity(slug: string, conn: Parameters<typeof samlClient>[1], samlResponse: string) {
  const { profile } = await samlClient(slug, conn)
    .validatePostResponseAsync({ SAMLResponse: samlResponse })
    .catch((e: Error) => {
      throw new SsoError(`The SAML response is not valid: ${e.message}`);
    });
  if (!profile) throw new SsoError("The SAML response has no assertion.");
  const assertionId = profileAssertionId(profile);
  if (assertionId && !(await firstUseOfAssertion(assertionId))) throw new SsoError("This SAML assertion was already used.");
  const candidates = [profile.email, profile.mail, profile["urn:oid:0.9.2342.19200300.100.1.3"], profile["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"], profile.nameID];
  const email = candidates.find((v): v is string => typeof v === "string" && /^[^@\s]+@[^@\s]+$/.test(v));
  if (!email) throw new SsoError("The SAML assertion has no email address (send NameID as email or an email attribute).");
  const name = [profile["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"], profile.displayName, profile.cn].find((v): v is string => typeof v === "string") ?? null;
  return { email: email.toLowerCase(), name, subject: profile.nameID };
}

function profileAssertionId(p: Profile): string | null {
  const a = p.getAssertion?.() as { Assertion?: { $?: { ID?: string } } } | undefined;
  return a?.Assertion?.$?.ID ?? p.ID ?? null;
}

// ───────────────────────── Sign-in ─────────────────────────

/**
 * Maps an IdP identity to a Relaseal user and membership. Only verified domains; JIT
 * provisioning when enabled; SCIM-deactivated members are refused.
 */
export async function resolveSsoUser(orgId: string, identity: { email: string; name: string | null; subject: string }) {
  const domains = await verifiedDomains(orgId);
  if (!domains.includes(emailDomain(identity.email))) throw new SsoError(`${identity.email} is not in a domain this organization verified for SSO.`);
  const db = systemDb();
  const [conn] = await db.select().from(ssoConnections).where(eq(ssoConnections.organizationId, orgId)).limit(1);
  if (!conn?.enabled) throw new SsoError("SSO is not enabled for this organization.");
  let [user] = await db.select().from(users).where(eq(users.emailNormalized, identity.email)).limit(1);
  if (user?.disabledAt) throw new SsoError("This account is disabled.");
  if (!user) {
    if (!conn.jitProvisioning) throw new SsoError("Your account has not been provisioned in Relaseal yet. Ask your administrator.");
    [user] = await db
      .insert(users)
      .values({ email: identity.email, emailNormalized: identity.email, name: (identity.name ?? identity.email.split("@")[0]).slice(0, 120), passwordHash: `sso$${randomBytes(24).toString("base64url")}`, authSource: "sso" })
      .returning();
  }
  const [scim] = await db.select().from(scimIdentities).where(and(eq(scimIdentities.organizationId, orgId), eq(scimIdentities.userId, user.id))).limit(1);
  if (scim && !scim.active) throw new SsoError("Your access to this organization was removed by your identity provider.");
  const [member] = await db.select().from(memberships).where(and(eq(memberships.organizationId, orgId), eq(memberships.userId, user.id))).limit(1);
  if (!member) {
    if (!conn.jitProvisioning) throw new SsoError("You are not a member of this organization yet. Ask your administrator.");
    await assertWithinPlan(orgId, "members").catch((e: Error) => {
      throw new SsoError(e.message);
    });
    await db.insert(memberships).values({ organizationId: orgId, userId: user.id, role: conn.defaultRole }).onConflictDoNothing();
  }
  await withOrg(orgId, (tx) => audit(tx, { ...systemActor(orgId), kind: "provider" }, "auth.sso_login", "user", user.id, { email: identity.email, provisioned: !member }));
  log.info("auth.sso_login", { orgId, userId: user.id });
  return user;
}

/** Password sign-in refused when an organization the user belongs to enforces SSO (owners keep break-glass access). */
export async function ssoEnforcedFor(userId: string, email: string): Promise<string | null> {
  const viaDomain = await ssoForEmail(email);
  if (viaDomain?.enforce) {
    const [m] = await systemDb().select({ role: memberships.role }).from(memberships).where(and(eq(memberships.organizationId, viaDomain.orgId), eq(memberships.userId, userId))).limit(1);
    if (m?.role !== "OWNER") return viaDomain.slug;
  }
  const rows = (await systemDb().execute(sql`
    select o.slug from relaseal.memberships m
    join relaseal.sso_connections c on c.organization_id = m.organization_id and c.enabled and c.enforce
    join relaseal.organizations o on o.id = m.organization_id
    where m.user_id = ${userId} and m.role <> 'OWNER' limit 1`)) as unknown as { slug: string }[];
  return rows[0]?.slug ?? null;
}
