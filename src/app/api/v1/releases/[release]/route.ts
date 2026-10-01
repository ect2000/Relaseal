import type { NextRequest } from "next/server";
import { handleApi, apiError, UUID } from "@/server/http/api";
import { withOrg } from "@/server/db/client";
import { loadPassport } from "@/server/services/passport";
import { passportExport } from "@/server/services/exports";

/** GET /api/v1/releases/{id} — the Release Passport (relaseal.passport/v1). */
export async function GET(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  return handleApi(req, "read", async (p) => {
    const passport = await withOrg(p.orgId, (tx) => loadPassport(tx, release));
    return passportExport(passport, { name: `API token ${p.prefix}`, email: "" });
  });
}
