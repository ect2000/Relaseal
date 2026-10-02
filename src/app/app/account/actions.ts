"use server";
import { and, eq } from "drizzle-orm";
import { unstable_rethrow } from "next/navigation";
import { revalidatePath } from "next/cache";
import { requireUser } from "@/server/auth/guard";
import { systemDb } from "@/server/db/client";
import { memberships, organizations, users } from "@/server/db/schema";
import { hashPassword, passwordProblem, verifyPassword } from "@/server/auth/password";
import { destroyOtherSessions, withinRateLimit } from "@/server/auth/session";
import { confirmMfaEnrollment, disableMfa, startMfaEnrollment } from "@/server/auth/mfa";
import { ServiceError } from "@/server/services/core";
import { log } from "@/server/log";
import { cookies } from "next/headers";
import { LOCALE_COOKIE } from "@/server/i18n";

export type AccountState = { ok: boolean; message?: string; secret?: string; uri?: string; codes?: string[] } | null;

async function guarded(fn: () => Promise<AccountState>): Promise<AccountState> {
  try {
    return await fn();
  } catch (e) {
    unstable_rethrow(e);
    if (e instanceof ServiceError) return { ok: false, message: e.message };
    log.error("account.action_failed", { error: e });
    return { ok: false, message: "Something went wrong." };
  }
}

export async function changePasswordAction(_: AccountState, data: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    if (!(await withinRateLimit(`pwchange:${user.id}`, 10, 3600))) return { ok: false, message: "Too many attempts. Try again later." };
    const current = String(data.get("current") ?? "").slice(0, 256);
    const next = String(data.get("next") ?? "").slice(0, 256);
    const [u] = await systemDb().select({ hash: users.passwordHash }).from(users).where(eq(users.id, user.id));
    if (!(await verifyPassword(current, u.hash))) return { ok: false, message: "Current password is incorrect." };
    const problem = passwordProblem(next);
    if (problem) return { ok: false, message: problem };
    await systemDb().update(users).set({ passwordHash: await hashPassword(next) }).where(eq(users.id, user.id));
    await destroyOtherSessions(user.id, true);
    log.info("auth.password_changed", { userId: user.id });
    return { ok: true, message: "Password changed. Other sessions were signed out." };
  });
}

export async function startMfaAction(_: AccountState, _d: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    if (user.mfa) return { ok: false, message: "Two-factor authentication is already enabled." };
    const { secret, uri } = await startMfaEnrollment(user);
    return { ok: true, secret, uri, message: "Add this key to your authenticator app, then enter a code to confirm." };
  });
}

export async function confirmMfaAction(_: AccountState, data: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    if (!(await withinRateLimit(`mfa-confirm:${user.id}`, 10, 900))) return { ok: false, message: "Too many attempts. Try again later." };
    const codes = await confirmMfaEnrollment(user.id, String(data.get("code") ?? ""));
    await destroyOtherSessions(user.id, true);
    revalidatePath("/app/account");
    return { ok: true, codes, message: "Two-factor authentication is on. Store these recovery codes safely — they are shown once." };
  });
}

export async function disableMfaAction(_: AccountState, data: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    if (!(await withinRateLimit(`mfa-disable:${user.id}`, 10, 900))) return { ok: false, message: "Too many attempts. Try again later." };
    await disableMfa(user.id, String(data.get("code") ?? ""));
    revalidatePath("/app/account");
    return { ok: true, message: "Two-factor authentication is off." };
  });
}

export async function notifyPreferenceAction(orgSlug: string, value: boolean, _: AccountState, _d: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    const [org] = await systemDb().select({ id: organizations.id }).from(organizations).where(eq(organizations.slug, orgSlug));
    if (!org) return { ok: false, message: "Organization not found." };
    await systemDb()
      .update(memberships)
      .set({ notifyEmail: value })
      .where(and(eq(memberships.organizationId, org.id), eq(memberships.userId, user.id)));
    revalidatePath("/app/account");
    return { ok: true, message: value ? "Email notifications on." : "Email notifications off." };
  });
}

/** Interface language: stored on the user and mirrored in a cookie. */
export async function languageAction(locale: "es" | "en", _: AccountState, _d: FormData): Promise<AccountState> {
  return guarded(async () => {
    const user = await requireUser();
    await systemDb().update(users).set({ locale }).where(eq(users.id, user.id));
    (await cookies()).set(LOCALE_COOKIE, locale, { path: "/", maxAge: 365 * 86_400, sameSite: "lax", secure: process.env.NODE_ENV === "production" });
    revalidatePath("/app", "layout");
    return { ok: true, message: locale === "es" ? "Idioma: español." : "Language: English." };
  });
}
