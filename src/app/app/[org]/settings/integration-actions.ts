"use server";
import { run, text, uuid } from "../../_lib/run";
import { createTokenConnection, disconnectConnection, rotateWebhookSecret, updateConnectionToken } from "@/server/services/connections";
import type { ActionState } from "@/components/app/forms";

export type ConnectState = (ActionState & { webhookUrl?: string; webhookSecret?: string; provider?: string }) | null;

export async function connectProviderAction(slug: string, _: ConnectState, data: FormData): Promise<ConnectState> {
  let out: { webhookUrl: string; webhookSecret: string } | null = null;
  const provider = text(data, "provider", 40);
  const res = await run(slug, "org.manage", async (_c, actor) => {
    out = await createTokenConnection(actor, { provider, baseUrl: text(data, "baseUrl", 500), token: text(data, "token", 4096), label: text(data, "label", 80) });
    return "Connected and verified. Configure the webhook below; the secret is shown only once.";
  });
  return res?.ok && out ? { ...res, ...(out as { webhookUrl: string; webhookSecret: string }), provider } : res;
}

export async function updateConnectionTokenAction(slug: string, id: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await updateConnectionToken(actor, uuid(id), text(data, "token", 4096));
    return "Token verified and updated.";
  });
}

export async function rotateWebhookSecretAction(slug: string, id: string, _: ConnectState, _d: FormData): Promise<ConnectState> {
  let out: { webhookUrl: string; webhookSecret: string } | null = null;
  const res = await run(slug, "org.manage", async (_c, actor) => {
    out = await rotateWebhookSecret(actor, uuid(id));
    return "New webhook secret generated. Update it in the provider; the old one no longer works.";
  });
  return res?.ok && out ? { ...res, ...(out as { webhookUrl: string; webhookSecret: string }) } : res;
}

export async function disconnectConnectionAction(slug: string, id: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await disconnectConnection(actor, uuid(id));
    return "Disconnected. Captured evidence is kept; repositories stop syncing.";
  });
}
