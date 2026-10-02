import { NextResponse, type NextRequest } from "next/server";
import { timingSafeEqual } from "node:crypto";
import { env } from "@/server/env";
import { drainJobs } from "@/server/jobs/runner";
import { runScheduledTasks } from "@/server/jobs/scheduler";

export const maxDuration = 60;

/** Vercel Cron target (self-hosted installs run scripts/worker.ts instead). */
export async function GET(req: NextRequest) {
  const secret = env().CRON_SECRET;
  const given = req.headers.get("authorization") ?? "";
  const expected = `Bearer ${secret}`;
  if (!secret || given.length !== expected.length || !timingSafeEqual(Buffer.from(given), Buffer.from(expected)))
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const scheduled = await runScheduledTasks();
  const processed = await drainJobs(50_000);
  return NextResponse.json({ ok: true, ...scheduled, processed });
}
