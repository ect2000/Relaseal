// Self-hosted background worker: drains the job queue continuously and runs the scheduled
// tasks every few minutes (replaces Vercel Cron). Run one or more instances:
//   npx tsx --conditions=react-server scripts/worker.ts
// Jobs are claimed with FOR UPDATE SKIP LOCKED, so several workers can run safely.
import { drainJobs } from "../src/server/jobs/runner";
import { runScheduledTasks } from "../src/server/jobs/scheduler";
import { log } from "../src/server/log";
import { reportError } from "../src/server/monitoring";

const POLL_MS = Number(process.env.WORKER_POLL_MS ?? 5_000);
const SCHEDULE_MS = Number(process.env.WORKER_SCHEDULE_MS ?? 5 * 60_000);
let stopping = false;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function main() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
  log.info("worker.started", { pollMs: POLL_MS, scheduleMs: SCHEDULE_MS });
  let nextSchedule = 0;
  while (!stopping) {
    try {
      if (Date.now() >= nextSchedule) {
        const r = await runScheduledTasks();
        log.info("worker.scheduled", r as Record<string, unknown>);
        nextSchedule = Date.now() + SCHEDULE_MS;
      }
      const processed = await drainJobs(55_000);
      if (processed) log.info("worker.drained", { processed });
    } catch (e) {
      log.error("worker.loop_failed", { error: e });
      reportError(e, { where: "worker" });
    }
    for (let waited = 0; waited < POLL_MS && !stopping; waited += 500) await sleep(500);
  }
  log.info("worker.stopped", {});
  process.exit(0);
}

for (const sig of ["SIGTERM", "SIGINT"] as const)
  process.on(sig, () => {
    log.info("worker.stopping", { signal: sig });
    stopping = true;
  });

main().catch((e) => {
  log.error("worker.crashed", { error: e });
  process.exit(1);
});
