import "server-only";
import { cache } from "react";
import { cookies, headers } from "next/headers";
import { createHash, randomBytes } from "node:crypto";
import { and, eq, gt, isNull, sql } from "drizzle-orm";
import { systemDb } from "../db/client";
import { sessions, users } from "../db/schema";

const SECURE = process.env.NODE_ENV === "production";
// __Host- prefix: Secure, Path=/, no Domain — cannot be set by a subdomain.
export const SESSION_COOKIE = SECURE ? "__Host-relaseal_session" : "relaseal_session";
const TTL_MS = 30 * 24 * 3600 * 1000;

const hashToken = (t: string) => createHash("sha256").update(t).digest("hex");

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  /** TOTP enabled, or signed in through SSO (the identity provider enforces strong authentication). */
  mfa: boolean;
  sso: boolean;
}

export async function createSession(userId: string, via: { method: "password" | "sso"; ssoOrganizationId?: string | null } = { method: "password" }) {
  const token = randomBytes(32).toString("base64url");
  const ua = (await headers()).get("user-agent")?.slice(0, 256) ?? null;
  const expiresAt = new Date(Date.now() + TTL_MS);
  await systemDb().insert(sessions).values({ userId, tokenHash: hashToken(token), expiresAt, userAgent: ua, authMethod: via.method, ssoOrganizationId: via.ssoOrganizationId ?? null });
  const [u] = await systemDb().select({ locale: users.locale }).from(users).where(eq(users.id, userId)).limit(1);
  if (u?.locale) (await cookies()).set("rs_lang", u.locale, { path: "/", maxAge: 365 * 86_400, sameSite: "lax", secure: SECURE });
  (await cookies()).set(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: SECURE,
    sameSite: "lax",
    path: "/",
    expires: expiresAt,
  });
}

export const currentUser = cache(async (): Promise<SessionUser | null> => {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token || token.length > 100) return null;
  const db = systemDb();
  const [row] = await db
    .select({ sid: sessions.id, lastSeen: sessions.lastSeenAt, method: sessions.authMethod, id: users.id, email: users.email, name: users.name, mfaAt: users.totpEnabledAt })
    .from(sessions)
    .innerJoin(users, eq(users.id, sessions.userId))
    .where(and(eq(sessions.tokenHash, hashToken(token)), gt(sessions.expiresAt, new Date()), isNull(users.disabledAt)))
    .limit(1);
  if (!row) return null;
  if (Date.now() - row.lastSeen.getTime() > 3600_000)
    await db.update(sessions).set({ lastSeenAt: new Date() }).where(eq(sessions.id, row.sid));
  return { id: row.id, email: row.email, name: row.name, mfa: !!row.mfaAt || row.method === "sso", sso: row.method === "sso" };
});

/** Signs the user out everywhere except, optionally, the current session. */
export async function destroyOtherSessions(userId: string, keepCurrent: boolean) {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  const keep = keepCurrent && token ? hashToken(token) : null;
  await systemDb()
    .delete(sessions)
    .where(keep ? and(eq(sessions.userId, userId), sql`${sessions.tokenHash} <> ${keep}`) : eq(sessions.userId, userId));
}

export async function destroySession() {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE)?.value;
  if (token) await systemDb().delete(sessions).where(eq(sessions.tokenHash, hashToken(token)));
  store.delete(SESSION_COOKIE);
}

/**
 * Atomic fixed-window counter shared across serverless instances.
 * Returns true while the caller is within `max` attempts per `windowSeconds`.
 */
export async function withinRateLimit(key: string, max: number, windowSeconds: number): Promise<boolean> {
  const hashed = hashToken(key);
  const rows = await systemDb().execute<{ count: number }>(sql`
    insert into relaseal.auth_rate_limits (key, count, window_start) values (${hashed}, 1, now())
    on conflict (key) do update set
      count = case when relaseal.auth_rate_limits.window_start < now() - make_interval(secs => ${windowSeconds})
                   then 1 else relaseal.auth_rate_limits.count + 1 end,
      window_start = case when relaseal.auth_rate_limits.window_start < now() - make_interval(secs => ${windowSeconds})
                   then now() else relaseal.auth_rate_limits.window_start end
    returning count`);
  return Number(rows[0]?.count ?? 0) <= max;
}

export async function clientIp(): Promise<string> {
  const h = await headers();
  return h.get("x-real-ip") ?? h.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
}
