import { NextResponse, after, type NextRequest } from "next/server";
import { env } from "@/server/env";
import { verifyWebhookSignature } from "@/server/providers/github/app";
import { handleGithubWebhook, markDelivery } from "@/server/services/github-app";
import { drainJobs } from "@/server/jobs/runner";
import { log } from "@/server/log";

const MAX_BODY = 5 * 1024 * 1024;

export async function POST(req: NextRequest) {
  const secret = env().GITHUB_WEBHOOK_SECRET;
  if (!secret || !env().DATABASE_URL) return NextResponse.json({ error: "not_configured" }, { status: 503 });
  if (Number(req.headers.get("content-length") ?? "0") > MAX_BODY) return NextResponse.json({ error: "too_large" }, { status: 413 });
  const raw = await req.text();
  if (raw.length > MAX_BODY) return NextResponse.json({ error: "too_large" }, { status: 413 });
  if (!verifyWebhookSignature(secret, raw, req.headers.get("x-hub-signature-256"))) {
    log.warn("webhook.bad_signature", { event: req.headers.get("x-github-event") });
    return NextResponse.json({ error: "invalid_signature" }, { status: 401 });
  }
  const event = req.headers.get("x-github-event") ?? "";
  const delivery = req.headers.get("x-github-delivery") ?? "";
  if (!delivery || !/^[A-Za-z0-9-]{8,100}$/.test(delivery)) return NextResponse.json({ error: "missing_delivery" }, { status: 400 });
  if (event === "ping") return NextResponse.json({ ok: true });
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(raw);
  } catch {
    return NextResponse.json({ error: "invalid_json" }, { status: 400 });
  }
  try {
    const result = await handleGithubWebhook(event, delivery, payload);
    log.info("webhook.processed", { event, delivery, result });
    if (result.startsWith("ignored") || result === "untracked repository") await markDelivery(delivery, "ignored", result);
    after(() => drainJobs().catch((e) => log.error("jobs.drain_failed", { error: e })));
    return NextResponse.json({ ok: true, result });
  } catch (e) {
    log.error("webhook.failed", { event, delivery, error: e });
    await markDelivery(delivery, "failed", e instanceof Error ? e.message : "error").catch(() => {});
    return NextResponse.json({ error: "processing_failed" }, { status: 500 });
  }
}
