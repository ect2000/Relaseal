"use server";
import { redirect } from "next/navigation";
import { unstable_rethrow } from "next/navigation";
import { requireUser } from "@/server/auth/guard";
import { acceptInvitation, createOrganization } from "@/server/services/orgs";
import { withinRateLimit } from "@/server/auth/session";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";
import { log } from "@/server/log";

export async function createOrganizationAction(_: ActionState, data: FormData): Promise<ActionState> {
  const user = await requireUser();
  let slug: string;
  if (!(await withinRateLimit(`org-create:${user.id}`, 5, 86400)))
    return { ok: false, message: "Organization limit reached for today. Contact support if you need more." };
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

export async function acceptInvitationAction(invitationId: string, _: ActionState, _data: FormData): Promise<ActionState> {
  const user = await requireUser();
  let slug: string;
  try {
    if (!/^[0-9a-f-]{36}$/i.test(invitationId)) throw new ServiceError("Invitation not found.", "not_found");
    slug = (await acceptInvitation(user, invitationId)).slug;
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof ServiceError) return { ok: false, message: e.message };
    log.error("invitation.accept_failed", { error: e });
    return { ok: false, message: "Could not accept the invitation." };
  }
  redirect(`/app/${slug}`);
}
