"use server";
import { redirect } from "next/navigation";
import { unstable_rethrow } from "next/navigation";
import { requireUser } from "@/server/auth/guard";
import { createOrganization } from "@/server/services/orgs";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";
import { log } from "@/server/log";

export async function createOrganizationAction(_: ActionState, data: FormData): Promise<ActionState> {
  const user = await requireUser();
  let slug: string;
  try {
    const org = await createOrganization(user.id, String(data.get("name") ?? "").slice(0, 120));
    slug = org.slug;
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof ServiceError) return { ok: false, message: e.message };
    log.error("org.create_failed", { error: e });
    return { ok: false, message: "Could not create the organization." };
  }
  redirect(`/app/${slug}`);
}
