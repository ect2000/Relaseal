import type { NextRequest } from "next/server";
import { handleApi } from "@/server/http/api";
import { withOrg } from "@/server/db/client";
import { listProducts } from "@/server/services/products";

/** GET /api/v1/products */
export async function GET(req: NextRequest) {
  return handleApi(req, "read", async (p) => {
    const rows = await withOrg(p.orgId, (tx) => listProducts(tx));
    return { data: rows.map((r) => ({ slug: r.slug, name: r.name, type: r.productType, releases: r.releaseCount, createdAt: r.createdAt.toISOString() })) };
  });
}
