import { NextResponse, type NextRequest } from "next/server";
import { timingSafeEqual } from "node:crypto";
import { env } from "@/server/env";
import { drainJobs } from "@/server/jobs/runner";
import { scheduleRescans } from "@/server/services/github-app";

export const maxDuration = 60;

/** Vercel Cron target: retries/drains the job queue and schedules daily vulnerability rescans. */
export async function GET(req: NextRequest) {
  const secret = env().CRON_SECRET;
  const given = req.headers.get("authorization") ?? "";
  const expected = `Bearer ${secret}`;
  if (!secret || given.length !== expected.length || !timingSafeEqual(Buffer.from(given), Buffer.from(expected)))
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  const rescans = await scheduleRescans();
  const processed = await drainJobs(50_000);
  return NextResponse.json({ ok: true, rescans, processed });
}
