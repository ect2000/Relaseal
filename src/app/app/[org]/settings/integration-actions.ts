"use server";
import { run, text, uuid } from "../../_lib/run";
import { createTokenConnection, disconnectConnection, rotateWebhookSecret, updateConnectionToken } from "@/server/services/connections";
import { discoverNow, updateDiscoverySettings } from "@/server/services/discovery";
import type { ActionState } from "@/components/app/forms";

export type ConnectState = (ActionState & { webhookUrl?: string; webhookSecret?: string; provider?: string; importUrl?: string; manageWebhooks?: boolean }) | null;

export async function connectProviderAction(slug: string, _: ConnectState, data: FormData): Promise<ConnectState> {
  let out: { id: string; webhookUrl: string; webhookSecret: string } | null = null;
  const provider = text(data, "provider", 40);
  const manageWebhooks = data.get("manageWebhooks") === "on";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    const c = await createTokenConnection(actor, { provider, baseUrl: text(data, "baseUrl", 500), token: text(data, "token", 4096), label: text(data, "label", 80), manageWebhooks });
    out = c;
    const found = await discoverNow(actor.orgId, c.id, 15_000);
    const listed = found.done ? `Found ${found.seen} repositor${found.seen === 1 ? "y" : "ies"}.` : found.error ? `Repository listing failed: ${found.error}` : "Listing repositories in the background.";
    return `Connected and verified. ${listed}`;
  });
  if (!res?.ok || !out) return res;
  const c = out as { id: string; webhookUrl: string; webhookSecret: string };
  return { ...res, webhookUrl: c.webhookUrl, webhookSecret: c.webhookSecret, provider, manageWebhooks, importUrl: `/app/${slug}/repositories?connection=${c.id}` };
}

export async function discoverySettingsAction(slug: string, id: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await updateDiscoverySettings(actor, uuid(id), {
      autoDiscover: data.get("autoDiscover") === "on",
      autoImport: data.get("autoImport") === "on",
      manageWebhooks: data.get("manageWebhooks") === "on",
      discoverFilter: text(data, "discoverFilter", 500),
    });
    return "Settings saved.";
  });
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
