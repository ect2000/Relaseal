// SSO (OIDC + SAML) and SCIM against a real database, with simulated identity providers
// that sign tokens/assertions with real keys.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import postgres from "postgres";
import { and, eq } from "drizzle-orm";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { SignedXml } from "xml-crypto";
import { migrate } from "../../scripts/db-migrate";
import { systemDb, withOrg } from "../../src/server/db/client";
import * as schema from "../../src/server/db/schema";
import { createOrganization } from "../../src/server/services/orgs";
import { addDomain, saveSso, txtRecord, verifyDomain } from "../../src/server/services/sso-admin";
import { oidcIdentity, resolveSsoUser, samlIdentity, sealSsoState, openSsoState, ssoEnforcedFor, ssoForEmail, SsoError } from "../../src/server/auth/sso";
import { createUser, deleteUser, listUsers, patchUser, ScimError } from "../../src/server/services/scim";
import type { Actor } from "../../src/server/services/core";

const url = process.env.TEST_DATABASE_URL;
if (!url) throw new Error("TEST_DATABASE_URL is required for integration tests");
process.env.DATABASE_URL = url;
process.env.APP_SECRET = "integration-test-secret-0123456789abcdef";
process.env.NEXT_PUBLIC_SITE_URL = "https://relaseal.test";

const ISSUER = "https://idp.acme.example";
let A: Actor, B: Actor, slug: string;
let keys: Awaited<ReturnType<typeof generateKeyPair>>;
let jwk: Record<string, unknown>;

before(async () => {
  const raw = postgres(url, { max: 1, onnotice: () => {} });
  await raw.unsafe("drop schema if exists relaseal cascade");
  await raw.end();
  await migrate(url, () => {});
  const [u] = await systemDb().insert(schema.users).values({ email: "owner@acme.example", emailNormalized: "owner@acme.example", name: "Owner", passwordHash: "x" }).returning();
  const [u2] = await systemDb().insert(schema.users).values({ email: "b@other.example", emailNormalized: "b@other.example", name: "B", passwordHash: "x" }).returning();
  const org = await createOrganization(u.id, "Acme");
  slug = org.slug;
  A = { orgId: org.id, userId: u.id, role: "OWNER", kind: "user" };
  B = { orgId: (await createOrganization(u2.id, "Other")).id, userId: u2.id, role: "OWNER", kind: "user" };
  keys = await generateKeyPair("RS256");
  jwk = { ...(await exportJWK(keys.publicKey)), kid: "k1", alg: "RS256", use: "sig" };
});

after(async () => {
  const g = globalThis as unknown as { __relasealDb?: { $client: { end: () => Promise<void> } } };
  await g.__relasealDb?.$client.end();
});

const txt = (records: Record<string, string[]>) => async (host: string) => (records[host] ?? []).map((r) => [r]);

test("domains: claim, DNS TXT verification, uniqueness across organizations", async () => {
  await assert.rejects(withOrg(A.orgId, (tx) => addDomain(tx, A, "gmail.com")), /Public email providers/);
  const d = await withOrg(A.orgId, (tx) => addDomain(tx, A, "Acme.Example"));
  assert.equal(d.domain, "acme.example");
  await assert.rejects(withOrg(B.orgId, (tx) => addDomain(tx, B, "acme.example")), /already claimed/);
  await assert.rejects(withOrg(A.orgId, (tx) => verifyDomain(tx, A, "acme.example", txt({}))), /TXT record not found/);
  const v = await withOrg(A.orgId, (tx) => verifyDomain(tx, A, "acme.example", txt({ "_relaseal-verification.acme.example": [txtRecord(d.verificationToken)] })));
  assert.ok(v.verifiedAt);
});

test("OIDC: id_token verified (signature, issuer, audience, nonce); JIT provisioning; verified domains only", async () => {
  const sign = (claims: Record<string, unknown>, opts: { aud?: string; iss?: string } = {}) =>
    new SignJWT(claims).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(opts.iss ?? ISSUER).setAudience(opts.aud ?? "relaseal-client").setIssuedAt().setExpirationTime("5m").setSubject("u-1").sign(keys.privateKey);
  let idToken = "";
  const idp = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const u = new URL(String(input));
    if (u.pathname === "/.well-known/openid-configuration")
      return new Response(JSON.stringify({ issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks`, token_endpoint_auth_methods_supported: ["client_secret_post"] }));
    if (u.pathname === "/jwks") return new Response(JSON.stringify({ keys: [jwk] }));
    if (u.pathname === "/token") {
      const form = new URLSearchParams(String(init.body));
      if (form.get("client_secret") !== "s3cret" || !form.get("code_verifier")) return new Response(JSON.stringify({ error: "invalid_client" }), { status: 401 });
      return new Response(JSON.stringify({ id_token: idToken, access_token: "x" }));
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;

  await assert.rejects(withOrg(B.orgId, (tx) => saveSso(tx, B, { protocol: "oidc", enabled: true, enforce: false, jitProvisioning: true, defaultRole: "ENGINEER", issuer: ISSUER, clientId: "c", clientSecret: "s" })), /Verify at least one email domain/);
  // Configure without enabling (the discovery check runs on enable; here the IdP is simulated).
  await withOrg(A.orgId, (tx) => saveSso(tx, A, { protocol: "oidc", enabled: false, enforce: false, jitProvisioning: true, defaultRole: "ENGINEER", issuer: ISSUER, clientId: "relaseal-client", clientSecret: "s3cret" }));
  await systemDb().update(schema.ssoConnections).set({ enabled: true }).where(eq(schema.ssoConnections.organizationId, A.orgId));
  const [conn] = await systemDb().select().from(schema.ssoConnections).where(eq(schema.ssoConnections.organizationId, A.orgId));
  assert.ok(conn.clientSecretEnc && !conn.clientSecretEnc.includes("s3cret"), "secret sealed");
  assert.equal((await ssoForEmail("dev@acme.example"))?.slug, slug);
  assert.equal(await ssoForEmail("dev@other.example"), null);

  const { state, nonce } = sealSsoState(A.orgId, "/app");
  const st = openSsoState(state, nonce)!;
  assert.equal(openSsoState(state, "other-nonce"), null, "bound to the browser nonce cookie");

  idToken = await sign({ email: "dev@acme.example", name: "Dev One", nonce });
  const id = await oidcIdentity(conn, "code-1", st, idp);
  assert.deepEqual(id, { email: "dev@acme.example", name: "Dev One", subject: "u-1" });
  idToken = await sign({ email: "dev@acme.example", nonce: "replayed" });
  await assert.rejects(oidcIdentity(conn, "code-2", st, idp), /does not belong to this sign-in/);
  idToken = await sign({ email: "dev@acme.example", nonce }, { aud: "someone-else" });
  await assert.rejects(oidcIdentity(conn, "code-3", st, idp), /not valid/);
  const other = await generateKeyPair("RS256");
  idToken = await new SignJWT({ email: "dev@acme.example", nonce }).setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(ISSUER).setAudience("relaseal-client").setExpirationTime("5m").sign(other.privateKey);
  await assert.rejects(oidcIdentity(conn, "code-4", st, idp), /not valid/, "forged signature");

  const user = await resolveSsoUser(A.orgId, id);
  assert.equal(user.authSource, "sso");
  const [m] = await systemDb().select().from(schema.memberships).where(and(eq(schema.memberships.organizationId, A.orgId), eq(schema.memberships.userId, user.id)));
  assert.equal(m.role, "ENGINEER", "JIT with the default role");
  await assert.rejects(resolveSsoUser(A.orgId, { email: "b@other.example", name: null, subject: "x" }), /not in a domain this organization verified/, "IdP cannot assert outside addresses");

  // Enforcement: members must use SSO; owners keep password access.
  await systemDb().update(schema.ssoConnections).set({ enforce: true }).where(eq(schema.ssoConnections.organizationId, A.orgId));
  assert.equal(await ssoEnforcedFor(user.id, "dev@acme.example"), slug);
  assert.equal(await ssoEnforcedFor(A.userId!, "owner@acme.example"), null);
  await systemDb().update(schema.ssoConnections).set({ enforce: false }).where(eq(schema.ssoConnections.organizationId, A.orgId));
});

function samlResponse(email: string, opts: { audience?: string; notOnOrAfter?: Date; assertionId?: string } = {}) {
  const now = new Date();
  const until = opts.notOnOrAfter ?? new Date(now.getTime() + 5 * 60_000);
  const aid = opts.assertionId ?? `_${randomUUID()}`;
  const audience = opts.audience ?? `https://relaseal.test/api/sso/saml/${slug}/metadata`;
  const acs = `https://relaseal.test/api/sso/saml/${slug}/acs`;
  const assertion = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${aid}" Version="2.0" IssueInstant="${now.toISOString()}"><saml:Issuer>https://idp.acme.example/saml</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${until.toISOString()}" Recipient="${acs}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${new Date(now.getTime() - 60_000).toISOString()}" NotOnOrAfter="${until.toISOString()}"><saml:AudienceRestriction><saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now.toISOString()}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
  const sig = new SignedXml({ privateKey: readFileSync(new URL("../fixtures/saml/idp.key", import.meta.url)), signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#" });
  sig.addReference({ xpath: "//*[local-name(.)='Assertion']", transforms: ["http://www.w3.org/2000/09/xmldsig#enveloped-signature", "http://www.w3.org/2001/10/xml-exc-c14n#"], digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256" });
  sig.computeSignature(assertion, { location: { reference: "//*[local-name(.)='Issuer']", action: "after" } });
  const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r${randomUUID()}" Version="2.0" IssueInstant="${now.toISOString()}" Destination="${acs}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.acme.example/saml</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${sig.getSignedXml()}</samlp:Response>`;
  return Buffer.from(xml).toString("base64");
}

test("SAML: signed assertion accepted once; wrong audience, tampering and replay rejected", async () => {
  const cert = readFileSync(new URL("../fixtures/saml/idp.crt", import.meta.url), "utf8");
  await withOrg(A.orgId, (tx) => saveSso(tx, A, { protocol: "saml", enabled: true, enforce: false, jitProvisioning: true, defaultRole: "VIEWER", idpEntryPoint: "https://idp.acme.example/saml/sso", idpCertificate: cert }));
  const [conn] = await systemDb().select().from(schema.ssoConnections).where(eq(schema.ssoConnections.organizationId, A.orgId));
  const aid = `_${randomUUID()}`;
  const ok = samlResponse("saml.user@acme.example", { assertionId: aid });
  const id = await samlIdentity(slug, conn, ok);
  assert.equal(id.email, "saml.user@acme.example");
  await assert.rejects(samlIdentity(slug, conn, ok), /already used/, "replay");
  await assert.rejects(samlIdentity(slug, conn, samlResponse("x@acme.example", { audience: "https://evil.example/sp" })), SsoError);
  const tampered = Buffer.from(Buffer.from(samlResponse("victim@acme.example"), "base64").toString().replace("victim@acme.example", "admin@acme.example")).toString("base64");
  await assert.rejects(samlIdentity(slug, conn, tampered), /not valid/, "signature covers the NameID");
  await assert.rejects(samlIdentity(slug, conn, samlResponse("late@acme.example", { notOnOrAfter: new Date(Date.now() - 10 * 60_000) })), SsoError, "expired");
  const user = await resolveSsoUser(A.orgId, id);
  const [m] = await systemDb().select().from(schema.memberships).where(and(eq(schema.memberships.organizationId, A.orgId), eq(schema.memberships.userId, user.id)));
  assert.equal(m.role, "VIEWER");
});

test("SCIM: provision with role, filter, deactivate, owners protected, verified domains only", async () => {
  await assert.rejects(createUser(A.orgId, { userName: "x@other.example" }), (e: unknown) => e instanceof ScimError && e.status === 400);
  const u = await createUser(A.orgId, { userName: "scim.one@acme.example", name: { givenName: "Scim", familyName: "One" }, externalId: "ext-1", roles: [{ value: "security", primary: true }], active: true });
  assert.equal(u.userName, "scim.one@acme.example");
  assert.deepEqual(u.roles, [{ value: "security", primary: true }]);
  await assert.rejects(createUser(A.orgId, { userName: "scim.one@acme.example" }), (e: unknown) => e instanceof ScimError && e.status === 409);
  const list = await listUsers(A.orgId, 'userName eq "SCIM.ONE@acme.example"', 1, 10);
  assert.equal(list.totalResults, 1);
  assert.equal((await listUsers(A.orgId, 'externalId eq "ext-1"', 1, 10)).totalResults, 1);
  assert.equal((await listUsers(B.orgId, 'userName eq "scim.one@acme.example"', 1, 10)).totalResults, 0, "tenant scoped");
  const off = await patchUser(A.orgId, String(u.id), { Operations: [{ op: "Replace", value: { active: false } }] });
  assert.equal(off.active, false);
  const [m] = await systemDb().select().from(schema.memberships).where(and(eq(schema.memberships.organizationId, A.orgId), eq(schema.memberships.userId, String(u.id))));
  assert.equal(m, undefined, "deactivated users lose the membership");
  await assert.rejects(resolveSsoUser(A.orgId, { email: "scim.one@acme.example", name: null, subject: "s" }), /removed by your identity provider/);
  const on = await patchUser(A.orgId, String(u.id), { Operations: [{ op: "replace", path: "active", value: "True" }] });
  assert.equal(on.active, true);
  await assert.rejects(deleteUser(A.orgId, A.userId!), (e: unknown) => e instanceof ScimError && e.status === 403, "owners cannot be deprovisioned via SCIM");
  await deleteUser(A.orgId, String(u.id));
  assert.equal((await listUsers(A.orgId, 'userName eq "scim.one@acme.example"', 1, 10)).Resources[0].active, false);
});
