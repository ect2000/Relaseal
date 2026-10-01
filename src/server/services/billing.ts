// Subscriptions with Stripe Checkout / Customer Portal (REST, no SDK) and signed
// webhooks; plan limits enforced on products, members and SSO/SCIM.
import "server-only";
import { createHmac, timingSafeEqual } from "node:crypto";
import { and, eq, isNull, sql } from "drizzle-orm";
import { systemDb, type Tx } from "../db/client";
import { billingEvents, memberships, organizations, products, subscriptions, type Plan } from "../db/schema";
import { env } from "../env";
import { entitlements, limitMessage } from "../billing/plans";
import { siteUrl } from "@/lib/site";
import { audit, ServiceError, systemActor, type Actor } from "./core";
import { withOrg } from "../db/client";
import { log } from "../log";

export const billingEnabled = () => Boolean(env().STRIPE_SECRET_KEY);
const TRIAL_DAYS = 30;

export async function subscriptionFor(orgId: string) {
  const db = systemDb();
  const [row] = await db.select().from(subscriptions).where(eq(subscriptions.organizationId, orgId)).limit(1);
  if (row) return row;
  // Lazily start the trial (organizations created before billing existed get one too).
  const [created] = await db
    .insert(subscriptions)
    .values({ organizationId: orgId, plan: "trial", status: "trialing", trialEndsAt: new Date(Date.now() + TRIAL_DAYS * 86_400_000) })
    .onConflictDoNothing()
    .returning();
  return created ?? (await db.select().from(subscriptions).where(eq(subscriptions.organizationId, orgId)).limit(1))[0];
}

export async function orgEntitlements(orgId: string) {
  if (!billingEnabled()) return entitlements(null, false);
  return entitlements(await subscriptionFor(orgId), true);
}

/** Throws when the organization's plan does not allow one more product / member, or a feature. */
export async function assertWithinPlan(orgId: string, kind: "products" | "members" | "sso" | "scim", tx?: Tx) {
  if (!billingEnabled()) return;
  const e = await orgEntitlements(orgId);
  if (kind === "sso" || kind === "scim") {
    if (!e.limits[kind]) throw new ServiceError(limitMessage(kind, e.effective), "forbidden");
    return;
  }
  const max = e.limits[kind];
  if (max === null) return;
  const db = tx ?? systemDb();
  const [{ n }] =
    kind === "products"
      ? await db.select({ n: sql<number>`count(*)::int` }).from(products).where(and(eq(products.organizationId, orgId), isNull(products.archivedAt)))
      : await systemDb().select({ n: sql<number>`count(*)::int` }).from(memberships).where(eq(memberships.organizationId, orgId));
  if (n >= max) throw new ServiceError(limitMessage(kind, e.effective), "forbidden");
}

// ───────────────────────── Stripe REST ─────────────────────────

function form(obj: Record<string, unknown>, prefix = ""): string[] {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}[${k}]` : k;
    if (v === undefined || v === null) return [];
    if (typeof v === "object") return Array.isArray(v) ? v.flatMap((x, i) => (typeof x === "object" ? form(x as Record<string, unknown>, `${key}[${i}]`) : [`${encodeURIComponent(`${key}[${i}]`)}=${encodeURIComponent(String(x))}`])) : form(v as Record<string, unknown>, key);
    return [`${encodeURIComponent(key)}=${encodeURIComponent(String(v))}`];
  });
}

async function stripe<T>(path: string, body: Record<string, unknown>, fetchImpl: typeof fetch = fetch): Promise<T> {
  const key = env().STRIPE_SECRET_KEY;
  if (!key) throw new ServiceError("Billing is not configured on this deployment.", "unavailable");
  const res = await fetchImpl(`https://api.stripe.com/v1${path}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/x-www-form-urlencoded" },
    body: form(body).join("&"),
    signal: AbortSignal.timeout(20000),
  });
  const json = (await res.json().catch(() => ({}))) as T & { error?: { message?: string } };
  if (!res.ok) {
    log.error("billing.stripe_error", { path, status: res.status, message: json.error?.message });
    throw new ServiceError("The payment provider could not process the request. Try again later.", "unavailable");
  }
  return json;
}

const priceFor = (plan: Plan) => (plan === "team" ? env().STRIPE_PRICE_TEAM : plan === "business" ? env().STRIPE_PRICE_BUSINESS : undefined);
const planForPrice = (price: string | null | undefined): Plan | null => (price && price === env().STRIPE_PRICE_TEAM ? "team" : price && price === env().STRIPE_PRICE_BUSINESS ? "business" : null);

export async function checkoutUrl(actor: Actor, plan: "team" | "business", fetchImpl: typeof fetch = fetch) {
  const price = priceFor(plan);
  if (!price) throw new ServiceError("This plan is not available for online checkout. Contact sales.", "unavailable");
  const sub = await subscriptionFor(actor.orgId);
  const [org] = await systemDb().select({ slug: organizations.slug, name: organizations.name }).from(organizations).where(eq(organizations.id, actor.orgId));
  let customer = sub.stripeCustomerId;
  if (!customer) {
    const c = await stripe<{ id: string }>("/customers", { name: org.name, metadata: { organization_id: actor.orgId } }, fetchImpl);
    customer = c.id;
    await systemDb().update(subscriptions).set({ stripeCustomerId: customer, updatedAt: new Date() }).where(eq(subscriptions.organizationId, actor.orgId));
  }
  const s = await stripe<{ url: string }>(
    "/checkout/sessions",
    {
      mode: "subscription",
      customer,
      client_reference_id: actor.orgId,
      line_items: [{ price, quantity: 1 }],
      allow_promotion_codes: true,
      billing_address_collection: "required",
      tax_id_collection: { enabled: true },
      subscription_data: { metadata: { organization_id: actor.orgId } },
      success_url: `${siteUrl()}/app/${org.slug}/settings/billing?checkout=success`,
      cancel_url: `${siteUrl()}/app/${org.slug}/settings/billing?checkout=cancel`,
    },
    fetchImpl,
  );
  await withOrg(actor.orgId, (tx) => audit(tx, actor, "billing.checkout_started", "organization", actor.orgId, { plan }));
  return s.url;
}

export async function portalUrl(actor: Actor, fetchImpl: typeof fetch = fetch) {
  const sub = await subscriptionFor(actor.orgId);
  if (!sub.stripeCustomerId) throw new ServiceError("No billing account yet. Choose a plan first.");
  const [org] = await systemDb().select({ slug: organizations.slug }).from(organizations).where(eq(organizations.id, actor.orgId));
  const s = await stripe<{ url: string }>("/billing_portal/sessions", { customer: sub.stripeCustomerId, return_url: `${siteUrl()}/app/${org.slug}/settings/billing` }, fetchImpl);
  return s.url;
}

/** Verifies the Stripe-Signature header (v1 HMAC-SHA256 over "t.payload", 5-minute tolerance). */
export function verifyStripeSignature(raw: string, header: string | null, secret: string, now = Date.now()) {
  const parts = Object.fromEntries((header ?? "").split(",").map((p) => p.split("=") as [string, string]));
  const t = Number(parts.t);
  if (!t || Math.abs(now / 1000 - t) > 300) return false;
  const expected = createHmac("sha256", secret).update(`${t}.${raw}`).digest("hex");
  return (header ?? "")
    .split(",")
    .filter((p) => p.startsWith("v1="))
    .some((p) => {
      const a = Buffer.from(p.slice(3)), b = Buffer.from(expected);
      return a.length === b.length && timingSafeEqual(a, b);
    });
}

type J = Record<string, unknown>;

export async function handleStripeEvent(event: { id: string; type: string; data: { object: J } }) {
  const db = systemDb();
  const fresh = await db.insert(billingEvents).values({ eventId: event.id.slice(0, 200), type: event.type.slice(0, 100) }).onConflictDoNothing().returning();
  if (!fresh.length) return "duplicate";
  const o = event.data.object;
  const orgOf = async () => {
    const meta = (o.metadata ?? {}) as Record<string, string>;
    const id = meta.organization_id ?? (typeof o.client_reference_id === "string" ? o.client_reference_id : null);
    if (id && /^[0-9a-f-]{36}$/i.test(id)) return id;
    if (typeof o.customer === "string") {
      const [s] = await db.select({ org: subscriptions.organizationId }).from(subscriptions).where(eq(subscriptions.stripeCustomerId, o.customer)).limit(1);
      return s?.org ?? null;
    }
    return null;
  };
  if (event.type === "checkout.session.completed") {
    const org = await orgOf();
    if (!org) return "ignored";
    await db.update(subscriptions).set({ stripeCustomerId: String(o.customer), stripeSubscriptionId: String(o.subscription ?? ""), updatedAt: new Date() }).where(eq(subscriptions.organizationId, org));
    return "linked";
  }
  if (event.type.startsWith("customer.subscription.")) {
    const org = await orgOf();
    if (!org) return "ignored";
    const items = ((o.items as J)?.data ?? []) as J[];
    const price = ((items[0]?.price ?? {}) as J).id as string | undefined;
    const plan = planForPrice(price);
    const status = event.type === "customer.subscription.deleted" ? "canceled" : String(o.status);
    const mapped = (["active", "past_due", "canceled", "incomplete", "trialing"] as const).find((x) => x === status) ?? (status === "unpaid" ? "past_due" : "incomplete");
    const end = typeof o.current_period_end === "number" ? new Date(o.current_period_end * 1000) : typeof (items[0] ?? {}).current_period_end === "number" ? new Date(Number(items[0].current_period_end) * 1000) : null;
    await db
      .update(subscriptions)
      .set({ ...(plan ? { plan } : {}), status: mapped, currentPeriodEnd: end, stripeSubscriptionId: String(o.id), updatedAt: new Date() })
      .where(eq(subscriptions.organizationId, org));
    await withOrg(org, (tx) => audit(tx, { ...systemActor(org), kind: "provider" }, "billing.subscription_updated", "organization", org, { plan, status: mapped }));
    return `subscription ${mapped}`;
  }
  return "ignored";
}
