import { NextResponse, type NextRequest } from "next/server";
import { env } from "@/server/env";
import { handleStripeEvent, verifyStripeSignature } from "@/server/services/billing";
import { log } from "@/server/log";

/** Stripe webhook (endpoint secret in STRIPE_WEBHOOK_SECRET). */
export async function POST(req: NextRequest) {
  const secret = env().STRIPE_WEBHOOK_SECRET;
  if (!secret || !env().DATABASE_URL) return NextResponse.json({ error: "not_configured" }, { status: 503 });
  const raw = await req.text();
  if (raw.length > 1024 * 1024) return NextResponse.json({ error: "too_large" }, { status: 413 });
  if (!verifyStripeSignature(raw, req.headers.get("stripe-signature"), secret)) {
    log.warn("billing.bad_signature", {});
    return NextResponse.json({ error: "invalid_signature" }, { status: 400 });
  }
  try {
    const result = await handleStripeEvent(JSON.parse(raw));
    log.info("billing.webhook", { result });
    return NextResponse.json({ received: true, result });
  } catch (e) {
    log.error("billing.webhook_failed", { error: e });
    return NextResponse.json({ error: "processing_failed" }, { status: 500 });
  }
}
