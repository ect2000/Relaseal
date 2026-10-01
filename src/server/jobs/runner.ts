import "server-only";
import { systemDb } from "../db/client";
import { log } from "../log";
import { OsvProvider } from "../providers/osv";
import { ProviderError } from "../providers/types";
import { ServiceError, systemActor } from "../services/core";
import { providerFor } from "../services/source";
import { collectRelease, syncRepository } from "../services/sync";
import { scanRelease } from "../services/scan";
import { discoverRepositories } from "../services/discovery";
import { ensureRepositoryWebhook } from "../services/managed-webhooks";
import { deliverWebhook } from "../services/events";
import { notifyEvent } from "../notify/email";
import { claimJobs, completeJob, failJob, type ClaimedJob } from "./queue";

async function handle(job: ClaimedJob) {
  const actor = systemActor(job.organization_id);
  const p = job.payload as Record<string, string>;
  switch (job.kind) {
    case "repository.sync":
      return syncRepository(actor, p.repositoryId, providerFor);
    case "repository.webhook":
      return ensureRepositoryWebhook(job.organization_id, p.repositoryId);
    case "connection.discover":
      return discoverRepositories(job.organization_id, p.connectionId);
    case "release.collect":
      return collectRelease(actor, p.releaseId, providerFor);
    case "release.scan":
      return scanRelease(actor, p.releaseId, new OsvProvider());
    case "webhook.deliver":
      return deliverWebhook(job.organization_id, p.deliveryId);
    case "notify.email":
      return notifyEvent(job.organization_id, p.eventId);
    default:
      throw new ServiceError(`Unknown job kind ${job.kind}`);
  }
}

let draining: Promise<number> | null = null;

/** Drains ready jobs until the queue is empty or the time budget is spent. */
export function drainJobs(budgetMs = 25_000): Promise<number> {
  if (draining) return draining;
  draining = (async () => {
    const db = systemDb();
    const deadline = Date.now() + budgetMs;
    let processed = 0;
    while (Date.now() < deadline) {
      const batch = await claimJobs(db, 3);
      if (!batch.length) break;
      await Promise.all(
        batch.map(async (job) => {
          const started = Date.now();
          try {
            const result = await handle(job);
            await completeJob(db, job.id);
            log.info("job.succeeded", { id: job.id, kind: job.kind, org: job.organization_id, ms: Date.now() - started, result: result as unknown as Record<string, unknown> });
          } catch (e) {
            const retryable = e instanceof ProviderError ? e.retryable : !(e instanceof ServiceError);
            const message = e instanceof Error ? e.message : String(e);
            // Only messages we wrote are shown to tenants; anything else stays in logs.
            const visible = e instanceof ServiceError || e instanceof ProviderError ? message : "Internal error (logged)";
            await failJob(db, job, visible, retryable);
            log.error("job.failed", { id: job.id, kind: job.kind, org: job.organization_id, attempt: job.attempts, retryable, error: message });
          }
          processed++;
        }),
      );
    }
    return processed;
  })().finally(() => {
    draining = null;
  });
  return draining;
}
