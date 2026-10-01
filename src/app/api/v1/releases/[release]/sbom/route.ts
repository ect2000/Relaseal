import type { NextRequest } from "next/server";
import { handleApi, apiError, readBodyCapped, UUID } from "@/server/http/api";
import { importSbom } from "@/server/services/sbom";
import { ServiceError } from "@/server/services/core";

const MAX = 4 * 1024 * 1024;

/** POST /api/v1/releases/{id}/sbom — upload a CycloneDX or SPDX JSON SBOM (raw body). */
export async function POST(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  if (Number(req.headers.get("content-length") ?? 0) > MAX) return apiError(413, "too_large", "SBOM uploads are limited to 4 MB; attach larger SBOMs as release assets.");
  return handleApi(req, "write", async (_p, actor) => {
    const raw = await readBodyCapped(req, MAX);
    const name = (req.nextUrl.searchParams.get("filename") ?? "api-upload.json").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
    try {
      const sbom = await importSbom(actor, release, raw, { source: "upload", sourceRef: name });
      return { id: sbom.id, format: sbom.format, components: sbom.componentCount, sha256: sbom.rawSha256, scan: "queued", existing: false };
    } catch (e) {
      // Idempotent for CI re-runs: the identical SBOM is already attached.
      if (e instanceof ServiceError && e.code === "conflict") return { existing: true, message: e.message };
      throw e;
    }
  });
}
