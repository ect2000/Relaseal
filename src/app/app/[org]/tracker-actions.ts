"use server";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../_lib/run";
import { createIssueFor, removeTracker, saveTracker, type EntityType } from "@/server/services/trackers";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";

const ENTITIES: EntityType[] = ["vulnerability_occurrence", "risk", "incident"];

export async function createIssueAction(slug: string, entityType: string, entityId: string, _: ActionState, _d: FormData) {
  return run(slug, "vuln.triage", async (_c, actor) => {
    const type = ENTITIES.find((e) => e === entityType);
    if (!type) throw new ServiceError("Unknown item.");
    const link = await createIssueFor(actor, slug, type, uuid(entityId));
    return `Issue ${link.issueKey} created.`;
  });
}

export async function saveTrackerAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    const r = await withOrg(actor.orgId, (tx) =>
      saveTracker(tx, actor, {
        provider: text(data, "provider", 10),
        baseUrl: text(data, "baseUrl", 500),
        projectKey: text(data, "projectKey", 100),
        credential: text(data, "credential", 2000),
        autoCreateSeverity: text(data, "autoCreate", 10),
      }),
    );
    return `Connected${r.account ? ` as ${r.account}` : ""}.`;
  });
}

export async function removeTrackerAction(slug: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) => removeTracker(tx, actor));
    return "Issue tracker disconnected. Existing issue links are kept.";
  });
}
