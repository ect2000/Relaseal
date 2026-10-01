import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { entitlements, PLANS } from "../../src/server/billing/plans";
import { verifyStripeSignature } from "../../src/server/services/billing";

const day = 86_400_000;
const now = new Date("2026-10-01T00:00:00Z");

test("entitlements: self-hosted unlimited; trial, expiry, past-due grace, cancellation", () => {
  assert.equal(entitlements(null, false).limits.products, null);
  const trial = entitlements({ plan: "trial", status: "trialing", trialEndsAt: new Date(now.getTime() + 3 * day), currentPeriodEnd: null }, true, now);
  assert.deepEqual([trial.state, trial.daysLeft, trial.effective], ["trial", 3, "trial"]);
  const ended = entitlements({ plan: "trial", status: "trialing", trialEndsAt: new Date(now.getTime() - day), currentPeriodEnd: null }, true, now);
  assert.deepEqual([ended.state, ended.effective, ended.limits.products], ["trial_ended", "free", PLANS.free.limits.products]);
  const due = entitlements({ plan: "business", status: "past_due", trialEndsAt: null, currentPeriodEnd: new Date(now.getTime() - 3 * day) }, true, now);
  assert.deepEqual([due.state, due.effective], ["past_due", "business"]);
  const lapsed = entitlements({ plan: "business", status: "past_due", trialEndsAt: null, currentPeriodEnd: new Date(now.getTime() - 20 * day) }, true, now);
  assert.deepEqual([lapsed.state, lapsed.effective], ["grace_ended", "free"]);
  assert.equal(entitlements({ plan: "team", status: "canceled", trialEndsAt: null, currentPeriodEnd: null }, true, now).effective, "free");
  assert.equal(PLANS.team.limits.sso, false);
  assert.equal(PLANS.business.limits.scim, true);
});

test("Stripe signature: v1 HMAC over t.payload with 5-minute tolerance", () => {
  const secret = "whsec_test";
  const body = JSON.stringify({ id: "evt_1" });
  const t = Math.floor(now.getTime() / 1000);
  const sig = createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");
  assert.ok(verifyStripeSignature(body, `t=${t},v1=${sig}`, secret, now.getTime()));
  assert.ok(verifyStripeSignature(body, `t=${t},v1=deadbeef,v1=${sig}`, secret, now.getTime()), "any v1 may match (secret rotation)");
  assert.ok(!verifyStripeSignature(body + " ", `t=${t},v1=${sig}`, secret, now.getTime()), "tampered body");
  assert.ok(!verifyStripeSignature(body, `t=${t},v1=${sig}`, secret, now.getTime() + 10 * 60_000), "stale timestamp");
  assert.ok(!verifyStripeSignature(body, null, secret, now.getTime()));
});
