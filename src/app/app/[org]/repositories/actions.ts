"use server";
import { run, text, uuid } from "../../_lib/run";
import { importRepositories, listDiscovered, requestDiscovery, setDiscoveredStatus } from "@/server/services/discovery";
import { ServiceError } from "@/server/services/core";
import type { ActionState } from "@/components/app/forms";

/** Import / ignore / restore the selected (or a single) discovered repositories. */
export async function bulkRepositoriesAction(slug: string, _: ActionState, data: FormData): Promise<ActionState> {
  return run(slug, "org.manage", async (_c, actor) => {
    const intent = text(data, "intent", 20);
    const only = text(data, "only", 64);
    let ids = only ? [only] : data.getAll("ids").map(String);
    if (intent === "import_all") {
      const connectionId = text(data, "connection", 64);
      const rows = await listDiscovered(actor.orgId, { connectionId: connectionId ? uuid(connectionId) : null, status: "pending", q: text(data, "q", 100), limit: 500 });
      ids = rows.map((r) => r.id);
      if (!ids.length) throw new ServiceError("There are no repositories waiting to be imported.");
    }
    ids = ids.map(uuid);
    if (intent === "ignore") return `${await setDiscoveredStatus(actor, ids, "ignored")} repositor(ies) ignored.`;
    if (intent === "restore") return `${await setDiscoveredStatus(actor, ids, "pending")} repositor(ies) moved back to pending.`;
    const productId = text(data, "productId", 64);
    const r = await importRepositories(actor, ids, { productId: productId ? uuid(productId) : null });
    if (!r.imported) throw new ServiceError("Nothing to import: those repositories are already tracked.");
    return productId
      ? `Imported ${r.imported} repositor${r.imported === 1 ? "y" : "ies"} into the product. Releases are being discovered.`
      : `Imported ${r.imported} repositor${r.imported === 1 ? "y" : "ies"} as ${r.productsCreated} new product${r.productsCreated === 1 ? "" : "s"}. Releases are being discovered.`;
  });
}

export async function discoverNowAction(slug: string, connectionId: string, _: ActionState, _d: FormData) {
  return run(slug, "org.manage", async (_c, actor) => {
    await requestDiscovery(actor, uuid(connectionId));
    return "Looking for repositories… new ones appear here in a moment.";
  });
}
