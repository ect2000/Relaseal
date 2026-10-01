"use server";
import { redirect } from "next/navigation";
import { run } from "../../../_lib/run";
import { checkoutUrl, portalUrl } from "@/server/services/billing";
import type { ActionState } from "@/components/app/forms";

export async function checkoutAction(slug: string, plan: "team" | "business", _: ActionState, _d: FormData) {
  let url = "";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    url = await checkoutUrl(actor, plan);
  });
  if (res?.ok && url) redirect(url);
  return res;
}

export async function portalAction(slug: string, _: ActionState, _d: FormData) {
  let url = "";
  const res = await run(slug, "org.manage", async (_c, actor) => {
    url = await portalUrl(actor);
  });
  if (res?.ok && url) redirect(url);
  return res;
}
