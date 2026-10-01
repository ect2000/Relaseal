// SSO administration: connection settings, domain verification (DNS TXT) and SCIM tokens.
import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { resolveTxt } from "node:dns/promises";
import { and, desc, eq, isNotNull, isNull, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import { scimTokens, ssoConnections, ssoDomains } from "../db/schema";
import { appSecret } from "../env";
import { seal } from "../crypto";
import { validateBaseUrl } from "../net/safe";
import { oidcDiscovery } from "../auth/sso";
import { audit, ServiceError, type Actor } from "./core";
import { assertWithinPlan } from "./billing";

const DOMAIN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;
const PUBLIC_MAIL = new Set(["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com", "gmx.de", "aol.com"]);

export async function ssoSettings(tx: Tx) {
  const [conn] = await tx.select().from(ssoConnections).limit(1);
  const domains = await tx.select().from(ssoDomains).orderBy(ssoDomains.domain);
  const tokens = await tx.select({ id: scimTokens.id, prefix: scimTokens.prefix, createdAt: scimTokens.createdAt, lastUsedAt: scimTokens.lastUsedAt, revokedAt: scimTokens.revokedAt }).from(scimTokens).orderBy(desc(scimTokens.createdAt));
  return { conn: conn ?? null, domains, tokens };
}

function normalizeCert(pem: string) {
  const body = pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, "").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/=]{200,}$/.test(body)) throw new ServiceError("Paste the identity provider's signing certificate (PEM or base64).");
  return body;
}

export async function saveSso(
  tx: Tx,
  actor: Actor,
  input: {
    protocol: "oidc" | "saml";
    enabled: boolean;
    enforce: boolean;
    jitProvisioning: boolean;
    defaultRole: string;
    issuer?: string;
    clientId?: string;
    clientSecret?: string;
    idpEntryPoint?: string;
    idpIssuer?: string;
    idpCertificate?: string;
  },
) {
  const [existing] = await tx.select().from(ssoConnections).limit(1);
  const role = (["ADMIN", "ENGINEER", "SECURITY", "VIEWER"] as const).find((r) => r === input.defaultRole) ?? "VIEWER";
  const values: Partial<typeof ssoConnections.$inferInsert> = {
    protocol: input.protocol,
    enabled: input.enabled,
    enforce: input.enabled && input.enforce,
    jitProvisioning: input.jitProvisioning,
    defaultRole: role,
    updatedBy: actor.userId,
    updatedAt: new Date(),
  };
  if (input.protocol === "oidc") {
    if (input.issuer?.trim()) values.issuer = validateBaseUrl(input.issuer.trim(), false).toString().replace(/\/+$/, "");
    if (input.clientId?.trim()) values.clientId = input.clientId.trim().slice(0, 500);
    if (input.clientSecret?.trim()) values.clientSecretEnc = seal(input.clientSecret.trim(), appSecret());
  } else {
    if (input.idpEntryPoint?.trim()) {
      const u = validateBaseUrl(input.idpEntryPoint.trim().split("?")[0], false);
      values.idpEntryPoint = `${u.toString().replace(/\/+$/, "")}${input.idpEntryPoint.includes("?") ? `?${input.idpEntryPoint.split("?")[1]}` : ""}`.slice(0, 2000);
    }
    if (input.idpIssuer !== undefined) values.idpIssuer = input.idpIssuer.trim().slice(0, 500) || null;
    if (input.idpCertificate?.trim()) values.idpCertificate = normalizeCert(input.idpCertificate);
  }
  const merged = { ...existing, ...values };
  if (input.enabled) {
    await assertWithinPlan(actor.orgId, "sso");
    const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(ssoDomains).where(isNotNull(ssoDomains.verifiedAt));
    if (!n) throw new ServiceError("Verify at least one email domain before enabling SSO.");
    if (merged.protocol === "oidc") {
      if (!merged.issuer || !merged.clientId || !merged.clientSecretEnc) throw new ServiceError("Enter the issuer URL, client ID and client secret.");
      try {
        await oidcDiscovery(merged.issuer);
      } catch (e) {
        throw new ServiceError(`The issuer could not be reached: ${e instanceof Error ? e.message : "error"}`);
      }
    } else if (!merged.idpEntryPoint || !merged.idpCertificate) throw new ServiceError("Enter the IdP SSO URL and signing certificate.");
  }
  await tx
    .insert(ssoConnections)
    .values({ organizationId: actor.orgId, ...values } as typeof ssoConnections.$inferInsert)
    .onConflictDoUpdate({ target: ssoConnections.organizationId, set: values });
  await audit(tx, actor, "sso.settings_changed", "organization", actor.orgId, { protocol: input.protocol, enabled: input.enabled, enforce: values.enforce, jit: input.jitProvisioning, defaultRole: role });
}

/** Claims a domain; returns the TXT record to publish. Unverified claims expire after 7 days. */
export async function addDomain(tx: Tx, actor: Actor, raw: string) {
  const domain = raw.trim().toLowerCase().replace(/^@/, "").replace(/\.$/, "");
  if (!DOMAIN.test(domain) || domain.length > 253) throw new ServiceError("Enter a domain such as acme.com.");
  if (PUBLIC_MAIL.has(domain)) throw new ServiceError("Public email providers cannot be claimed.");
  const [other] = await systemDb().select().from(ssoDomains).where(eq(ssoDomains.domain, domain)).limit(1);
  if (other && other.organizationId !== actor.orgId) {
    const stale = !other.verifiedAt && other.createdAt.getTime() < Date.now() - 7 * 86_400_000;
    if (!stale) throw new ServiceError("This domain is already claimed by another organization.", "conflict");
    await systemDb().delete(ssoDomains).where(and(eq(ssoDomains.domain, domain), isNull(ssoDomains.verifiedAt)));
  }
  if (other?.organizationId === actor.orgId) return other;
  const [row] = await tx.insert(ssoDomains).values({ domain, organizationId: actor.orgId, verificationToken: randomBytes(18).toString("base64url") }).returning();
  await audit(tx, actor, "sso.domain_claimed", "organization", actor.orgId, { domain });
  return row;
}

export const txtRecord = (token: string) => `relaseal-verification=${token}`;

export async function verifyDomain(tx: Tx, actor: Actor, domain: string, resolver: (host: string) => Promise<string[][]> = resolveTxt) {
  const [row] = await tx.select().from(ssoDomains).where(eq(ssoDomains.domain, domain)).limit(1);
  if (!row) throw new ServiceError("Domain not found.", "not_found");
  if (row.verifiedAt) return row;
  const expected = txtRecord(row.verificationToken);
  const records = [
    ...(await resolver(`_relaseal-verification.${domain}`).catch(() => [] as string[][])),
    ...(await resolver(domain).catch(() => [] as string[][])),
  ].map((r) => r.join(""));
  if (!records.includes(expected)) throw new ServiceError(`TXT record not found yet. Publish "${expected}" at _relaseal-verification.${domain} (DNS can take a few minutes).`);
  const [updated] = await tx.update(ssoDomains).set({ verifiedAt: new Date() }).where(eq(ssoDomains.domain, domain)).returning();
  await audit(tx, actor, "sso.domain_verified", "organization", actor.orgId, { domain });
  return updated;
}

export async function removeDomain(tx: Tx, actor: Actor, domain: string) {
  const rows = await tx.delete(ssoDomains).where(eq(ssoDomains.domain, domain)).returning({ domain: ssoDomains.domain });
  if (!rows.length) throw new ServiceError("Domain not found.", "not_found");
  await audit(tx, actor, "sso.domain_removed", "organization", actor.orgId, { domain });
}

export const hashScimToken = (t: string) => createHash("sha256").update(t).digest("hex");

export async function createScimToken(tx: Tx, actor: Actor) {
  await assertWithinPlan(actor.orgId, "scim");
  const prefix = randomBytes(4).toString("hex");
  const token = `scim_${prefix}_${randomBytes(24).toString("base64url")}`;
  const [row] = await tx.insert(scimTokens).values({ organizationId: actor.orgId, tokenHash: hashScimToken(token), prefix, createdBy: actor.userId }).returning({ id: scimTokens.id });
  await audit(tx, actor, "scim.token_created", "organization", actor.orgId, { prefix });
  return { id: row.id, token };
}

export async function revokeScimToken(tx: Tx, actor: Actor, id: string) {
  const rows = await tx.update(scimTokens).set({ revokedAt: new Date() }).where(and(eq(scimTokens.id, id), isNull(scimTokens.revokedAt))).returning({ prefix: scimTokens.prefix });
  if (!rows.length) throw new ServiceError("Token not found.", "not_found");
  await audit(tx, actor, "scim.token_revoked", "organization", actor.orgId, { prefix: rows[0].prefix });
}
