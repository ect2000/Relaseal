import type { NextRequest } from "next/server";
import { handleApi, apiError } from "@/server/http/api";
import { withOrg } from "@/server/db/client";
import { answer } from "@/server/assistant/query";

/** GET /api/v1/vulnerabilities/{CVE|GHSA|…} — releases containing the vulnerability. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[A-Za-z0-9-]{4,60}$/.test(id)) return apiError(400, "invalid");
  return handleApi(req, "read", async (p) => {
    const r = await withOrg(p.orgId, (tx) => answer(tx, "_", `Which releases are affected by ${id.toUpperCase()}?`));
    return { id: id.toUpperCase(), summary: r.summary, occurrences: r.records.map((x) => ({ release: x.label, ...x.facts })) };
  });
}
