"use server";
import { redirect } from "next/navigation";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { systemDb } from "@/server/db/client";
import { users } from "@/server/db/schema";
import { env, productConfigured } from "@/server/env";
import { hashPassword, verifyPassword, passwordProblem, DUMMY_HASH } from "@/server/auth/password";
import { clientIp, createSession, destroySession, withinRateLimit } from "@/server/auth/session";
import type { ActionState } from "@/components/app/forms";
import { log } from "@/server/log";
import { verifySecondFactor } from "@/server/auth/mfa";

export type LoginState = (ActionState & { mfa?: boolean }) | null;

/** Only same-site app paths are accepted as post-login destinations. */
function safeNext(raw: FormDataEntryValue | null): string {
  const v = typeof raw === "string" ? raw : "";
  return /^\/app(\/[A-Za-z0-9/_\-?=&.%]*)?$/.test(v) && !v.startsWith("//") ? v : "/app";
}

const signupSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().max(256),
});

export async function signup(_: ActionState, data: FormData): Promise<ActionState> {
  if (!productConfigured()) return { ok: false, message: "The product workspace is not configured on this deployment." };
  if (env().ALLOW_SIGNUP !== "true") return { ok: false, message: "Self-service sign-up is closed. Ask your Relaseal contact for an invitation." };
  const parsed = signupSchema.safeParse({ name: data.get("name"), email: data.get("email"), password: data.get("password") });
  if (!parsed.success) return { ok: false, message: "Enter your name, a valid email and a password." };
  const problem = passwordProblem(parsed.data.password);
  if (problem) return { ok: false, message: problem };
  if (!(await withinRateLimit(`signup:${await clientIp()}`, 10, 3600)))
    return { ok: false, message: "Too many attempts. Try again later." };
  const db = systemDb();
  const existing = await db.select({ id: users.id }).from(users).where(eq(users.emailNormalized, parsed.data.email)).limit(1);
  if (existing.length) return { ok: false, message: "An account with this email already exists. Sign in instead." };
  const [user] = await db
    .insert(users)
    .values({ email: parsed.data.email, emailNormalized: parsed.data.email, name: parsed.data.name, passwordHash: await hashPassword(parsed.data.password) })
    .returning({ id: users.id });
  await createSession(user.id);
  log.info("auth.signup", { userId: user.id });
  redirect("/app");
}

export async function login(_: LoginState, data: FormData): Promise<LoginState> {
  if (!productConfigured()) return { ok: false, message: "The product workspace is not configured on this deployment." };
  const email = String(data.get("email") ?? "").trim().toLowerCase().slice(0, 254);
  const password = String(data.get("password") ?? "").slice(0, 256);
  const ip = await clientIp();
  // Per IP, and per (email, IP) so nobody can lock a victim out from elsewhere.
  if (!(await withinRateLimit(`login-ip:${ip}`, 30, 900)) || !(await withinRateLimit(`login-email:${email}:${ip}`, 10, 900)))
    return { ok: false, message: "Too many sign-in attempts. Wait 15 minutes and try again." };
  const [user] = await systemDb()
    .select({ id: users.id, hash: users.passwordHash, disabled: users.disabledAt, mfaAt: users.totpEnabledAt })
    .from(users)
    .where(eq(users.emailNormalized, email))
    .limit(1);
  const ok = await verifyPassword(password, user?.hash ?? DUMMY_HASH);
  if (!user || !ok || user.disabled) {
    log.warn("auth.login_failed", { reason: !user ? "unknown_user" : user.disabled ? "disabled" : "bad_password" });
    return { ok: false, message: "Email or password is incorrect." };
  }
  if (user.mfaAt) {
    const code = String(data.get("code") ?? "").trim().slice(0, 20);
    if (!code) return { ok: false, mfa: true, message: "Enter the code from your authenticator app (or a recovery code)." };
    if (!(await verifySecondFactor(user.id, code))) {
      log.warn("auth.login_failed", { reason: "bad_second_factor" });
      return { ok: false, mfa: true, message: "That code is not valid." };
    }
  }
  await createSession(user.id);
  redirect(safeNext(data.get("next")));
}

export async function logout() {
  await destroySession();
  redirect("/login");
}
