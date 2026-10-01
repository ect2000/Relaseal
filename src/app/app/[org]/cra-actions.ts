"use server";
import { withOrg } from "@/server/db/client";
import { run, text, uuid } from "../_lib/run";
import { saveDeclaration } from "@/server/services/declarations";
import { DECLARATION_FIELDS } from "@/server/compliance/declaration";
import { openCaseFromReport, savePolicy, setReportStatus } from "@/server/services/disclosure";
import { createAdvisory, publishAdvisory } from "@/server/services/advisories";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";
import { redirect } from "next/navigation";

export async function declarationAction(slug: string, productId: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const input = Object.fromEntries(DECLARATION_FIELDS.map((f) => [f.key, text(data, f.key, 2000)]));
    const r = await withOrg(actor.orgId, (tx) => saveDeclaration(tx, actor, uuid(productId), input));
    return `Revision ${r.revision} saved. Another approver must approve it before it is signed.`;
  });
}

const int = (v: string, d: number) => (/^\d+$/.test(v) ? Number(v) : d);

export async function disclosurePolicyAction(slug: string, _: ActionState, data: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await withOrg(actor.orgId, (tx) =>
      savePolicy(tx, actor, {
        published: data.get("published") === "on",
        contactEmail: text(data, "contactEmail", 320),
        contactUrl: text(data, "contactUrl", 2048),
        encryptionUrl: text(data, "encryptionUrl", 2048),
        websiteUrl: text(data, "websiteUrl", 2048),
        languages: text(data, "languages", 100),
        acknowledgeDays: int(text(data, "acknowledgeDays", 3), 5),
        triageDays: int(text(data, "triageDays", 3), 10),
        disclosureDays: int(text(data, "disclosureDays", 3), 90),
        safeHarbor: data.get("safeHarbor") === "on",
        intakeEnabled: data.get("intakeEnabled") === "on",
        extraTextEs: text(data, "extraTextEs", 8000),
        extraTextEn: text(data, "extraTextEn", 8000),
      }),
    );
    return data.get("published") === "on" ? "Policy saved and published." : "Policy saved (not published).";
  });
}

export async function reportStatusAction(slug: string, id: string, _: ActionState, data: FormData) {
  return run(slug, "framework.manage", async (_c, actor) => {
    const intent = text(data, "intent", 20);
    if (intent === "case" || intent === "case_aev") {
      const inc = await withOrg(actor.orgId, (tx) => openCaseFromReport(tx, actor, uuid(id), intent === "case_aev" ? "actively_exploited_vulnerability" : "vulnerability_case"));
      redirect(`/app/${slug}/incidents/${inc.id}`);
    }
    const status = (["acknowledged", "triaged", "rejected"] as const).find((s) => s === intent);
    if (!status) throw new ServiceError("Unknown action.");
    await withOrg(actor.orgId, (tx) => setReportStatus(tx, actor, uuid(id), status));
    return `Marked as ${status}.`;
  });
}

export async function createAdvisoryAction(slug: string, _: ActionState, data: FormData) {
  let id = "";
  const res = await run(slug, "framework.manage", async (_c, actor) => {
    const a = await withOrg(actor.orgId, (tx) =>
      createAdvisory(tx, actor, {
        title: text(data, "title", 200),
        trackingId: text(data, "trackingId", 63),
        vulnerabilityIds: text(data, "vulnerabilities", 2000).split(/[\s,]+/),
        releaseIds: data.getAll("releaseIds").map(String).map(uuid),
        summary: text(data, "summary", 8000),
        tlp: text(data, "tlp", 10),
      }),
    );
    id = a.id;
    return "Advisory created.";
  });
  if (res?.ok && id) redirect(`/app/${slug}/advisories/${id}`);
  return res;
}

export async function publishAdvisoryAction(slug: string, id: string, _: ActionState, data: FormData) {
  return run(slug, "framework.approve", async (_c, actor) => {
    const status = text(data, "status", 10) === "interim" ? "interim" : "final";
    const r = await withOrg(actor.orgId, (tx) => publishAdvisory(tx, actor, uuid(id), { status, changeSummary: text(data, "changeSummary", 1000) }));
    return `Published version ${r.version}.`;
  });
}
