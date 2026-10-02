import { NextResponse, type NextRequest } from "next/server";
import { timingSafeEqual } from "node:crypto";
import { sql } from "drizzle-orm";
import { env } from "@/server/env";
import { systemDb } from "@/server/db/client";
import { drainJobs } from "@/server/jobs/runner";
import { scheduleRescans } from "@/server/services/github-app";
import { scheduleDeadlineReminders, scheduleRepositorySyncs, scheduleSupportExpiryEvents } from "@/server/services/lifecycle";
import { scheduleDiscovery } from "@/server/services/discovery";
import { autoCreateIssues, syncIssueStatuses } from "@/server/services/trackers";

export const maxDuration = 60;

/** Vercel Cron target: retries/drains the job queue and schedules vulnerability rescans and repository syncs. */
export async function GET(req: NextRequest) {
  const secret = env().CRON_SECRET;
  const given = req.headers.get("authorization") ?? "";
  const expected = `Bearer ${secret}`;
  if (!secret || given.length !== expected.length || !timingSafeEqual(Buffer.from(given), Buffer.from(expected)))
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  await systemDb().execute(sql`delete from relaseal.auth_rate_limits where window_start < now() - interval '2 days'`);
  await systemDb().execute(sql`delete from relaseal.sessions where expires_at < now()`);
  await systemDb().execute(sql`delete from relaseal.jobs where status = 'succeeded' and finished_at < now() - interval '30 days'`);
  const rescans = await scheduleRescans();
  await scheduleSupportExpiryEvents();
  await scheduleDeadlineReminders();
  const syncs = await scheduleRepositorySyncs();
  const discoveries = await scheduleDiscovery();
  const issues = { created: await autoCreateIssues(), synced: await syncIssueStatuses() };
  const processed = await drainJobs(50_000);
  return NextResponse.json({ ok: true, rescans, syncs, discoveries, issues, processed });
}
