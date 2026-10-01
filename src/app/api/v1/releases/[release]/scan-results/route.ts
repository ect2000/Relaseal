import type { NextRequest } from "next/server";
import { handleApi, apiError, readBodyCapped, UUID } from "@/server/http/api";
import { importScannerReport } from "@/server/services/scanner-import";

const MAX = 16 * 1024 * 1024;

/**
 * POST /api/v1/releases/{id}/scan-results — import a scanner report (raw JSON body):
 * Trivy (--format json), Grype (-o json), Snyk CLI (--json), Dependency-Track FPF.
 * Findings are matched to the release's SBOM components.
 */
export async function POST(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  if (Number(req.headers.get("content-length") ?? 0) > MAX) return apiError(413, "too_large", "Scanner reports are limited to 16 MB.");
  return handleApi(req, "write", async (_p, actor) => importScannerReport(actor, release, await readBodyCapped(req, MAX)));
}
