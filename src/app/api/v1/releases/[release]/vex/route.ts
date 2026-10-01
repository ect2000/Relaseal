import type { NextRequest } from "next/server";
import { handleApi, apiError, UUID } from "@/server/http/api";
import { withOrg } from "@/server/db/client";
import { loadPassport } from "@/server/services/passport";
import { cyclonedxVex } from "@/server/services/exports";

/** GET /api/v1/releases/{id}/vex — CycloneDX 1.6 VEX for the release. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  return handleApi(req, "read", async (p) => cyclonedxVex(await withOrg(p.orgId, (tx) => loadPassport(tx, release))));
}
