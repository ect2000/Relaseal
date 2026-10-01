import type { NextRequest } from "next/server";
import { handleApi, apiError, readBodyCapped, UUID } from "@/server/http/api";
import { registerImage } from "@/server/services/supply-chain";
import { ServiceError } from "@/server/services/core";

/**
 * POST /api/v1/releases/{id}/images — {"reference":"ghcr.io/acme/agent:1.4.0"} (optional
 * "username"/"password" for a private registry; used once, never stored). Resolves the
 * digest and verifies Sigstore bundles attached as OCI referrers.
 */
export async function POST(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  return handleApi(req, "write", async (_p, actor) => {
    let body: { reference?: string; username?: string; password?: string };
    try {
      body = JSON.parse(await readBodyCapped(req, 64 * 1024));
    } catch (e) {
      if (e instanceof ServiceError) throw e;
      throw new ServiceError("Send JSON: {\"reference\": \"registry/repository:tag\"}");
    }
    const creds = body.username && body.password ? { username: String(body.username), password: String(body.password) } : null;
    return registerImage(actor, release, String(body.reference ?? ""), creds);
  });
}
