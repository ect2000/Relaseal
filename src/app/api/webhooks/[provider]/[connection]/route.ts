import { NextResponse, after, type NextRequest } from "next/server";
import { env } from "@/server/env";
import { handleProviderWebhook, markProviderDelivery } from "@/server/services/provider-webhooks";
import { drainJobs } from "@/server/jobs/runner";
import { log } from "@/server/log";

const MAX_BODY = 5 * 1024 * 1024;

/** Webhooks from GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo and GitHub Enterprise Server. */
export async function POST(req: NextRequest, { params }: { params: Promise<{ provider: string; connection: string }> }) {
  if (!env().DATABASE_URL) return NextResponse.json({ error: "not_configured" }, { status: 503 });
  const { provider, connection } = await params;
  if (Number(req.headers.get("content-length") ?? "0") > MAX_BODY) return NextResponse.json({ error: "too_large" }, { status: 413 });
  const raw = await req.text();
  if (raw.length > MAX_BODY) return NextResponse.json({ error: "too_large" }, { status: 413 });
  try {
    const out = await handleProviderWebhook(provider, connection, req.headers, raw);
    const key = out.deliveryKey;
    log.info("webhook.processed", { provider, connection, status: out.status, result: out.result });
    if (key && out.result.startsWith("ignored")) await markProviderDelivery(key, out.result);
    if (out.status === 200 && out.result.startsWith("queued")) after(() => drainJobs().catch((e) => log.error("jobs.drain_failed", { error: e })));
    return NextResponse.json(out.status === 200 ? { ok: true, result: out.result } : { error: out.result }, { status: out.status });
  } catch (e) {
    log.error("webhook.failed", { provider, connection, error: e });
    return NextResponse.json({ error: "processing_failed" }, { status: 500 });
  }
}
