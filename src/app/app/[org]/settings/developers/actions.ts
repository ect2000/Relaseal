"use server";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../../../_lib/run";
import { createApiToken, revokeApiToken } from "@/server/services/api-tokens";
import { createWebhookEndpoint, setWebhookActive } from "@/server/services/events";
import type { ActionState } from "@/components/app/forms";

export type SecretState = (ActionState & { secret?: string }) | null;

export async function createTokenAction(slug: string, _: SecretState, data: FormData): Promise<SecretState> {
  let secret = "";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    const t = await createApiToken(actor, { name: text(data, "name", 80), scopes: data.getAll("scopes").map(String), expiresInDays: Number(text(data, "days", 4) || 365) });
    secret = t.token;
    return "Token created. Copy it now — it is not shown again.";
  });
  return res?.ok ? { ...res, secret } : res;
}

export async function revokeTokenAction(slug: string, id: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await revokeApiToken(actor, uuid(id));
    return "Token revoked.";
  });
}

export async function createWebhookAction(slug: string, _: SecretState, data: FormData): Promise<SecretState> {
  let secret = "";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    const w = await withOrg(actor.orgId, (tx) => createWebhookEndpoint(tx, actor, { url: text(data, "url", 2048), events: data.getAll("events").map(String) }));
    secret = w.secret;
    return "Endpoint created. Copy the signing secret now — it is not shown again.";
  });
  return res?.ok ? { ...res, secret } : res;
}

export async function toggleWebhookAction(slug: string, id: string, active: boolean, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => setWebhookActive(tx, actor, uuid(id), active));
    return active ? "Endpoint enabled." : "Endpoint disabled.";
  });
}
