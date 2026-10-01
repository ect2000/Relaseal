// Email notifications for security-relevant events. Provider-neutral; the Resend
// adapter is used when RESEND_API_KEY and EMAIL_FROM are set, otherwise disabled.
import "server-only";
import { and, eq, inArray } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { memberships, organizations, outboundEvents, users } from "../db/schema";
import { env } from "../env";
import { siteUrl } from "@/lib/site";
import { networkCall } from "../providers/github/provider";
import { ProviderError } from "../providers/types";
import { render } from "./render";

export interface EmailMessage {
  to: string[];
  subject: string;
  text: string;
}

export interface EmailProvider {
  send(m: EmailMessage): Promise<void>;
}

class ResendProvider implements EmailProvider {
  constructor(
    private key: string,
    private from: string,
  ) {}
  async send(m: EmailMessage) {
    const res = await networkCall("Email provider", () =>
      fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${this.key}`, "Content-Type": "application/json" },
        body: JSON.stringify({ from: this.from, to: m.to, subject: m.subject, text: m.text }),
        signal: AbortSignal.timeout(15000),
        cache: "no-store",
      }),
    );
    if (!res.ok) throw new ProviderError(`Email provider error ${res.status}`, res.status, res.status >= 500 || res.status === 429);
  }
}

export function emailProvider(): EmailProvider | null {
  const e = env();
  return e.RESEND_API_KEY && e.EMAIL_FROM ? new ResendProvider(e.RESEND_API_KEY, e.EMAIL_FROM) : null;
}

/** Job handler: email one event to opted-in Owners, Admins and Security members. */
export async function notifyEvent(orgId: string, eventId: string) {
  const provider = emailProvider();
  if (!provider) return { skipped: "email disabled" };
  const [ev] = await withOrg(orgId, (tx) => tx.select().from(outboundEvents).where(eq(outboundEvents.id, eventId)));
  if (!ev) return { skipped: "event not found" };
  const db = systemDb();
  const [org] = await db.select({ name: organizations.name, slug: organizations.slug }).from(organizations).where(eq(organizations.id, orgId));
  const msg = render(ev.type, ev.payload, org.name, `${siteUrl()}/app/${org.slug}`);
  if (!msg) return { skipped: "not notifiable" };
  const rcpts = await db
    .select({ email: users.email })
    .from(memberships)
    .innerJoin(users, eq(users.id, memberships.userId))
    .where(and(eq(memberships.organizationId, orgId), eq(memberships.notifyEmail, true), inArray(memberships.role, ["OWNER", "ADMIN", "SECURITY"])));
  if (!rcpts.length) return { skipped: "no recipients" };
  // One message per recipient so addresses are not disclosed to each other.
  for (const r of rcpts.slice(0, 50)) await provider.send({ to: [r.email], ...msg });
  return { sent: Math.min(rcpts.length, 50) };
}
