// Periodic maintenance and scheduling, shared by the Vercel Cron route and the
// self-hosted worker. Every task is idempotent (deduplicated jobs and events), so running
// it often is safe.
import "server-only";
import { sql } from "drizzle-orm";
import { systemDb } from "../db/client";
import { scheduleRescans } from "../services/github-app";
import { scheduleDeadlineReminders, scheduleRepositorySyncs, scheduleSupportExpiryEvents } from "../services/lifecycle";
import { scheduleDiscovery } from "../services/discovery";
import { autoCreateIssues, syncIssueStatuses } from "../services/trackers";
import { log } from "../log";

async function step<T>(name: string, fn: () => Promise<T>): Promise<T | null> {
  try {
    return await fn();
  } catch (e) {
    log.error("scheduler.step_failed", { step: name, error: e });
    return null;
  }
}

export async function runScheduledTasks() {
  const db = systemDb();
  await step("cleanup", async () => {
    await db.execute(sql`delete from relaseal.auth_rate_limits where window_start < now() - interval '2 days'`);
    await db.execute(sql`delete from relaseal.sessions where expires_at < now()`);
    await db.execute(sql`delete from relaseal.jobs where status = 'succeeded' and finished_at < now() - interval '30 days'`);
    await db.execute(sql`delete from relaseal.sso_assertions where expires_at < now()`);
  });
  const rescans = await step("rescans", () => scheduleRescans());
  await step("support_expiry", () => scheduleSupportExpiryEvents());
  await step("deadline_reminders", () => scheduleDeadlineReminders());
  const syncs = await step("repository_syncs", () => scheduleRepositorySyncs());
  const discoveries = await step("discovery", () => scheduleDiscovery());
  const issuesCreated = await step("issues_autocreate", () => autoCreateIssues());
  const issuesSynced = await step("issues_sync", () => syncIssueStatuses());
  return { rescans, syncs, discoveries, issues: { created: issuesCreated, synced: issuesSynced } };
}
