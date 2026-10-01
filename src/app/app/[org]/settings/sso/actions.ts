"use server";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../../../_lib/run";
import { addDomain, createScimToken, removeDomain, revokeScimToken, saveSso, verifyDomain } from "@/server/services/sso-admin";
import type { ActionState } from "@/components/app/forms";
import type { SecretState } from "../developers/actions";

export async function saveSsoAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) =>
      saveSso(tx, actor, {
        protocol: text(data, "protocol", 10) === "saml" ? "saml" : "oidc",
        enabled: data.get("enabled") === "on",
        enforce: data.get("enforce") === "on",
        jitProvisioning: data.get("jit") === "on",
        defaultRole: text(data, "defaultRole", 20),
        issuer: text(data, "issuer", 500),
        clientId: text(data, "clientId", 500),
        clientSecret: text(data, "clientSecret", 2000),
        idpEntryPoint: text(data, "idpEntryPoint", 2000),
        idpIssuer: text(data, "idpIssuer", 500),
        idpCertificate: text(data, "idpCertificate", 20000),
      }),
    );
    return data.get("enabled") === "on" ? "Single sign-on saved and enabled." : "Saved (SSO disabled).";
  });
}

export async function addDomainAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    const d = await withOrg(actor.orgId, (tx) => addDomain(tx, actor, text(data, "domain", 253)));
    return `Publish the TXT record shown for ${d.domain}, then click Verify.`;
  });
}

export async function verifyDomainAction(slug: string, domain: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => verifyDomain(tx, actor, domain));
    return `${domain} verified.`;
  });
}

export async function removeDomainAction(slug: string, domain: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => removeDomain(tx, actor, domain));
    return `${domain} removed.`;
  });
}

export async function createScimTokenAction(slug: string, _: SecretState, _d: FormData): Promise<SecretState> {
  let secret = "";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    secret = (await withOrg(actor.orgId, (tx) => createScimToken(tx, actor))).token;
    return "SCIM token created. Copy it into your identity provider now — it is not shown again.";
  });
  return res?.ok ? { ...res, secret } : res;
}

export async function revokeScimTokenAction(slug: string, id: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => revokeScimToken(tx, actor, uuid(id)));
    return "Token revoked.";
  });
}
