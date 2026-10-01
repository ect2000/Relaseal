import type { NextRequest } from "next/server";
import { z } from "zod";
import { and, eq } from "drizzle-orm";
import { handleApi, readBodyCapped } from "@/server/http/api";
import { withOrg } from "@/server/db/client";
import { releases, repositories } from "@/server/db/schema";
import { getProductBySlug } from "@/server/services/products";
import { productReleaseList } from "@/server/services/queries";
import { registerRelease } from "@/server/services/sync";
import { ServiceError } from "@/server/services/core";

type Ctx = { params: Promise<{ product: string }> };

/** GET /api/v1/products/{slug}/releases — releases with evidence completeness. */
export async function GET(req: NextRequest, { params }: Ctx) {
  const { product } = await params;
  return handleApi(req, "read", async (p) => {
    const list = await withOrg(p.orgId, async (tx) => productReleaseList(tx, (await getProductBySlug(tx, product)).id, 100));
    return {
      total: list.total,
      data: list.items.map((r) => ({
        id: r.id,
        version: r.version,
        publishedAt: r.publishedAt?.toISOString() ?? null,
        completeness: { percent: r.percent, complete: r.complete, required: r.required },
        findings: r.findings,
        pendingFindings: r.pending,
        approved: r.approval?.decision === "approved" && r.approval.passportDigest === r.digest,
        digest: r.digest,
      })),
    };
  });
}

const Body = z.object({
  version: z.string().min(1).max(128),
  commitSha: z.string().regex(/^[0-9a-f]{40}$/).optional(),
  repository: z.string().max(200).optional(),
});

/** POST /api/v1/products/{slug}/releases — register a release from any CI (idempotent per version). */
export async function POST(req: NextRequest, { params }: Ctx) {
  const { product } = await params;
  return handleApi(req, "write", async (p, actor) => {
    const body = Body.safeParse(await readBodyCapped(req, 16_384).then((t) => JSON.parse(t)).catch(() => null));
    if (!body.success) throw new ServiceError("Body must be JSON: { version, commitSha?, repository? (owner/name of a connected repository) }");
    const { productId, repositoryId } = await withOrg(p.orgId, async (tx) => {
      const prod = await getProductBySlug(tx, product);
      let repositoryId: string | null = null;
      if (body.data.repository) {
        const [r] = await tx.select({ id: repositories.id }).from(repositories).where(and(eq(repositories.productId, prod.id), eq(repositories.fullName, body.data.repository)));
        if (!r) throw new ServiceError("Repository is not connected to this product.", "not_found");
        repositoryId = r.id;
      }
      return { productId: prod.id, repositoryId };
    });
    try {
      const rel = await registerRelease(actor, { productId, version: body.data.version, repositoryId, commitSha: body.data.commitSha ?? null });
      return { id: rel.id, version: rel.version, source: rel.source, existing: false };
    } catch (e) {
      // Idempotent for CI re-runs: the same version returns the existing release.
      if (!(e instanceof ServiceError) || e.code !== "conflict") throw e;
      const [existing] = await withOrg(p.orgId, (tx) => tx.select({ id: releases.id, version: releases.version, source: releases.source }).from(releases).where(and(eq(releases.productId, productId), eq(releases.version, body.data.version.trim()))));
      if (!existing) throw e;
      return { ...existing, existing: true };
    }
  });
}
