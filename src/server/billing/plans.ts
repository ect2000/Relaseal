// Plans and entitlements. Pure: no I/O. Without Stripe configured (self-hosted) every
// organization is unlimited.
import type { Plan } from "../db/schema";

export interface Limits {
  products: number | null;
  members: number | null;
  sso: boolean;
  scim: boolean;
}

export const PLANS: Record<Plan, { label: string; price: string; limits: Limits; blurb: string }> = {
  trial: { label: "Trial", price: "30 days free", limits: { products: 10, members: 10, sso: true, scim: true }, blurb: "Everything, for 30 days." },
  free: { label: "Free", price: "€0", limits: { products: 1, members: 3, sso: false, scim: false }, blurb: "One product, three members." },
  team: { label: "Team", price: "per month", limits: { products: 10, members: 15, sso: false, scim: false }, blurb: "Up to 10 products and 15 members." },
  business: { label: "Business", price: "per month", limits: { products: 50, members: 100, sso: true, scim: true }, blurb: "Up to 50 products, SSO and SCIM." },
  enterprise: { label: "Enterprise", price: "contract", limits: { products: null, members: null, sso: true, scim: true }, blurb: "Unlimited, SSO, SCIM, self-hosting option." },
};

export const UNLIMITED: Limits = { products: null, members: null, sso: true, scim: true };

export interface SubscriptionLike {
  plan: Plan;
  status: "trialing" | "active" | "past_due" | "canceled" | "incomplete";
  trialEndsAt: Date | null;
  currentPeriodEnd: Date | null;
}

/** Grace period after a failed payment before limits fall back to the free plan. */
const PAST_DUE_GRACE_DAYS = 14;

export function entitlements(sub: SubscriptionLike | null, billingEnabled: boolean, now = new Date()) {
  if (!billingEnabled) return { plan: "enterprise" as Plan, effective: "enterprise" as Plan, limits: UNLIMITED, state: "unmetered" as const, daysLeft: null };
  const s = sub ?? { plan: "trial" as Plan, status: "trialing" as const, trialEndsAt: null, currentPeriodEnd: null };
  let effective: Plan = s.plan;
  let state: "trial" | "trial_ended" | "active" | "past_due" | "grace_ended" | "canceled" = "active";
  let daysLeft: number | null = null;
  if (s.plan === "trial") {
    const ends = s.trialEndsAt?.getTime() ?? now.getTime();
    daysLeft = Math.max(0, Math.ceil((ends - now.getTime()) / 86_400_000));
    state = ends > now.getTime() ? "trial" : "trial_ended";
    if (state === "trial_ended") effective = "free";
  } else if (s.status === "past_due") {
    const since = s.currentPeriodEnd?.getTime() ?? now.getTime();
    state = now.getTime() - since > PAST_DUE_GRACE_DAYS * 86_400_000 ? "grace_ended" : "past_due";
    if (state === "grace_ended") effective = "free";
  } else if (s.status === "canceled" || s.status === "incomplete") {
    state = "canceled";
    effective = "free";
  }
  return { plan: s.plan, effective, limits: PLANS[effective].limits, state, daysLeft };
}

export function limitMessage(kind: "products" | "members" | "sso" | "scim", plan: Plan) {
  const label = PLANS[plan].label;
  if (kind === "sso" || kind === "scim") return `${kind.toUpperCase()} is included in the Business and Enterprise plans (current: ${label}). Upgrade in Settings → Billing.`;
  return `The ${label} plan allows ${PLANS[plan].limits[kind]} ${kind}. Upgrade in Settings → Billing to add more.`;
}
