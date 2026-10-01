// Postgres-backed job queue. Enqueue happens inside the caller's tenant transaction, so
// a job exists iff the triggering change committed (transactional outbox). Jobs are
// drained by `after()` right after the request and by a cron route for retries.
import { sql } from "drizzle-orm";
import type { Db, Tx } from "../db/client";
import { jobs } from "../db/schema";

export type JobKind =
  | "repository.sync"
  | "release.collect"
  | "release.scan"
  | "sbom.import_asset";

export async function enqueue(
  tx: Tx,
  orgId: string,
  kind: JobKind,
  payload: Record<string, unknown>,
  opts: { dedupeKey?: string; delaySeconds?: number } = {},
) {
  await tx
    .insert(jobs)
    .values({
      organizationId: orgId,
      kind,
      payload,
      status: "queued",
      dedupeKey: opts.dedupeKey ?? null,
      runAfter: new Date(Date.now() + (opts.delaySeconds ?? 0) * 1000),
    })
    .onConflictDoNothing();
}

export interface ClaimedJob {
  id: string;
  organization_id: string;
  kind: JobKind;
  payload: Record<string, unknown>;
  attempts: number;
  max_attempts: number;
}

/** Claims ready jobs across tenants (system context). Stale locks are reclaimed. */
export async function claimJobs(db: Db, limit: number): Promise<ClaimedJob[]> {
  return (await db.execute(sql`
    update relaseal.jobs set status = 'running', attempts = attempts + 1, locked_until = now() + interval '5 minutes'
    where id in (
      select id from relaseal.jobs
      where (status = 'queued' and run_after <= now()) or (status = 'running' and locked_until < now())
      order by run_after limit ${limit} for update skip locked)
    returning id, organization_id, kind, payload, attempts, max_attempts`)) as unknown as ClaimedJob[];
}

export async function completeJob(db: Db, id: string) {
  await db.execute(sql`update relaseal.jobs set status = 'succeeded', finished_at = now(), locked_until = null, last_error = null where id = ${id}`);
}

export async function failJob(db: Db, job: ClaimedJob, error: string, retryable: boolean) {
  const final = !retryable || job.attempts >= job.max_attempts;
  const backoff = Math.min(3600, 30 * 2 ** (job.attempts - 1));
  await db.execute(sql`
    update relaseal.jobs set
      status = ${final ? "failed" : "queued"},
      last_error = ${error.slice(0, 1000)},
      locked_until = null,
      run_after = now() + make_interval(secs => ${backoff}),
      finished_at = ${final ? sql`now()` : sql`null`}
    where id = ${job.id}`);
}
