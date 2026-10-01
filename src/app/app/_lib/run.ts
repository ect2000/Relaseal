import "server-only";
import { after } from "next/server";
import { revalidatePath } from "next/cache";
import { unstable_rethrow } from "next/navigation";
import { requireOrg, ForbiddenError, type OrgContext } from "@/server/auth/guard";
import { can, type Permission } from "@/server/domain/roles";
import { ServiceError, type Actor } from "@/server/services/core";
import { ProviderError } from "@/server/providers/types";
import { drainJobs } from "@/server/jobs/runner";
import { log } from "@/server/log";
import type { ActionState } from "@/components/app/forms";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function uuid(v: unknown): string {
  if (typeof v !== "string" || !UUID.test(v)) throw new ServiceError("Invalid identifier.", "invalid");
  return v;
}

export function actorOf(ctx: OrgContext): Actor {
  return { orgId: ctx.org.id, userId: ctx.user.id, role: ctx.role, kind: "user" };
}

/**
 * Wraps a server action: authenticate, resolve tenant from slug + membership,
 * authorise, run, revalidate, and turn known errors into user-facing messages.
 */
export async function run(
  slug: string,
  permission: Permission,
  fn: (ctx: OrgContext, actor: Actor) => Promise<string | void>,
): Promise<ActionState> {
  try {
    const ctx = await requireOrg(slug);
    if (!can(ctx.role, permission)) return { ok: false, message: "Your role does not allow this action." };
    const message = await fn(ctx, actorOf(ctx));
    after(() => drainJobs().catch((e) => log.error("jobs.drain_failed", { error: e })));
    revalidatePath(`/app/${slug}`, "layout");
    return { ok: true, message: message || "Saved.", at: Date.now() };
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof ServiceError || e instanceof ForbiddenError || e instanceof ProviderError) return { ok: false, message: e.message };
    log.error("action.failed", { error: e });
    return { ok: false, message: "Something went wrong. The error has been logged." };
  }
}

export function text(data: FormData, key: string, max = 4000): string {
  const v = data.get(key);
  return typeof v === "string" ? v.slice(0, max) : "";
}
