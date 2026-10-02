import Link from "next/link";
import { and, eq, isNull, sql } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { systemDb, withOrg } from "@/server/db/client";
import { memberships, products } from "@/server/db/schema";
import { can } from "@/server/domain/roles";
import { billingEnabled, orgEntitlements, subscriptionFor } from "@/server/services/billing";
import { PLANS } from "@/server/billing/plans";
import { env } from "@/server/env";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { checkoutAction, portalAction } from "./actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "Billing" };

const fmt = (n: number | null) => (n === null ? "unlimited" : String(n));

export default async function Billing({ params, searchParams }: { params: Promise<{ org: string }>; searchParams: Promise<{ checkout?: string }> }) {
  const t = await getT();
  const { org: slug } = await params;
  const { checkout } = await searchParams;
  const ctx = await requireOrg(slug);
  const manage = can(ctx.role, "org.manage");
  if (!billingEnabled())
    return (
      <div className="rs-stack" style={{ maxWidth: 720 }}>
        <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/settings`}>{t("Settings")}</Link><span aria-hidden>/</span><span aria-current="page">{t("Billing")}</span></nav>
        <h1 className="rs-h1">{t("Billing")}</h1>
        <p className="rs-alert info">{t("This deployment has no plan limits (self-hosted or billing not configured).")}</p>
      </div>
    );
  const [sub, e, usedProducts, usedMembers] = await Promise.all([
    subscriptionFor(ctx.org.id),
    orgEntitlements(ctx.org.id),
    withOrg(ctx.org.id, async (tx) => (await tx.select({ n: sql<number>`count(*)::int` }).from(products).where(and(isNull(products.archivedAt))))[0].n),
    systemDb().select({ n: sql<number>`count(*)::int` }).from(memberships).where(eq(memberships.organizationId, ctx.org.id)).then((r) => r[0].n),
  ]);
  const plan = PLANS[sub.plan];
  return (
    <div className="rs-stack">
      <nav className="rs-crumbs" aria-label="Breadcrumb"><Link href={`/app/${slug}/settings`}>{t("Settings")}</Link><span aria-hidden>/</span><span aria-current="page">{t("Billing")}</span></nav>
      <h1 className="rs-h1">{t("Billing")}</h1>
      {checkout === "success" && <p className="rs-alert ok">{t("Thank you. Your subscription is being activated; this page updates within a minute.")}</p>}
      {checkout === "cancel" && <p className="rs-alert info">{t("Checkout cancelled. Nothing was charged.")}</p>}
      {e.state === "trial_ended" && <p className="rs-alert warn">{t("Your trial has ended. Existing evidence stays available; choose a plan to add products and members again.")}</p>}
      {e.state === "past_due" && <p className="rs-alert warn">{t("The last payment failed. Update the payment method to keep your plan.")}</p>}

      <div className="rs-grid cols-3">
        <div className="rs-card rs-stat"><b>{plan.label}</b><span>{e.state === "trial" ? `${e.daysLeft} day(s) left in the trial` : sub.status}{sub.currentPeriodEnd ? ` · renews ` : ""}{sub.currentPeriodEnd && <When date={sub.currentPeriodEnd} />}</span></div>
        <div className="rs-card rs-stat"><b>{usedProducts} / {fmt(e.limits.products)}</b><span>{t("Products")}</span></div>
        <div className="rs-card rs-stat"><b>{usedMembers} / {fmt(e.limits.members)}</b><span>{t("Members")}</span></div>
      </div>

      <div className="rs-grid cols-3">
        {(["team", "business", "enterprise"] as const).map((p) => (
          <section key={p} className="rs-card pad rs-stack" style={{ gap: 8 }}>
            <h2 className="rs-h2" style={{ margin: 0 }}>{PLANS[p].label}</h2>
            <p className="rs-small rs-muted" style={{ margin: 0 }}>{PLANS[p].blurb}</p>
            <ul className="rs-small" style={{ margin: 0, paddingLeft: 18 }}>
              <li>{fmt(PLANS[p].limits.products)} products</li>
              <li>{fmt(PLANS[p].limits.members)} members</li>
              <li>{PLANS[p].limits.sso ? "SSO (OIDC/SAML) and SCIM" : "Email + password with 2FA"}</li>
            </ul>
            {sub.plan === p && sub.status === "active" ? (
              <span className="rs-chip ok">current plan</span>
            ) : p === "enterprise" ? (
              <a className="rs-btn" href={`mailto:${env().EMAIL_FROM?.replace(/.*<|>.*/g, "") ?? "sales@relaseal.com"}?subject=Relaseal%20Enterprise`}>{t("Contact us")}</a>
            ) : manage ? (
              <ActionForm action={checkoutAction.bind(null, slug, p)} className="rs-row">
                <SubmitButton className="rs-btn primary" pendingLabel={t("Opening checkout…")}>Choose {PLANS[p].label}</SubmitButton>
              </ActionForm>
            ) : null}
          </section>
        ))}
      </div>
      {manage && sub.stripeCustomerId && (
        <ActionForm action={portalAction.bind(null, slug)} className="rs-row">
          <SubmitButton className="rs-btn" pendingLabel={t("Opening…")}>{t("Invoices, payment method and cancellation")}</SubmitButton>
        </ActionForm>
      )}
      <p className="rs-small rs-muted">{t("Payments are processed by Stripe. Prices exclude VAT; invoices include your VAT ID.")}</p>
    </div>
  );
}
