import { NextResponse } from "next/server";
import { sql } from "drizzle-orm";
import { productConfigured } from "@/server/env";
import { systemDb } from "@/server/db/client";
import { monitoringEnabled } from "@/server/monitoring";

export const dynamic = "force-dynamic";

/**
 * Liveness/readiness for load balancers and uptime monitors. 200 "ok", 200 "degraded"
 * (jobs waiting > 15 min: is a worker or the cron running?), 503 when the database fails.
 * Exposes counts only, no tenant data.
 */
export async function GET() {
  const headers = { "Cache-Control": "no-store" };
  if (!productConfigured()) return NextResponse.json({ status: "ok", database: "not_configured" }, { headers });
  const started = Date.now();
  try {
    const [row] = (await systemDb().execute(sql`
      select
        (select count(*)::int from relaseal.jobs where status = 'queued' and run_after <= now()) as ready,
        (select coalesce(extract(epoch from now() - min(run_after)), 0)::int from relaseal.jobs where status = 'queued' and run_after <= now()) as oldest_seconds,
        (select count(*)::int from relaseal.jobs where status = 'running') as running,
        (select count(*)::int from relaseal.jobs where status = 'failed' and finished_at > now() - interval '24 hours') as failed_24h`)) as unknown as {
      ready: number;
      oldest_seconds: number;
      running: number;
      failed_24h: number;
    }[];
    const degraded = row.oldest_seconds > 900;
    return NextResponse.json(
      {
        status: degraded ? "degraded" : "ok",
        database: { ok: true, latencyMs: Date.now() - started },
        queue: { ready: row.ready, running: row.running, oldestReadySeconds: row.oldest_seconds, failedLast24h: row.failed_24h },
        monitoring: monitoringEnabled(),
        version: process.env.VERCEL_GIT_COMMIT_SHA ?? process.env.RELASEAL_VERSION ?? null,
      },
      { headers },
    );
  } catch {
    return NextResponse.json({ status: "down", database: { ok: false } }, { status: 503, headers });
  }
}
