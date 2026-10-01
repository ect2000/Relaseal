import { NextResponse, type NextRequest } from "next/server";
import { and, eq } from "drizzle-orm";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { advisoryRevisions, securityAdvisories } from "@/server/db/schema";
import { csafFileName } from "@/server/compliance/csaf";

/** Download a published CSAF revision (any TLP) for members of the organization. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ org: string; advisory: string }> }) {
  const { org: slug, advisory: id } = await params;
  const version = Number(req.nextUrl.searchParams.get("version"));
  if (!/^[0-9a-f-]{36}$/i.test(id) || !Number.isSafeInteger(version)) return NextResponse.json({ error: "not_found" }, { status: 404 });
  const ctx = await requireOrg(slug);
  const row = await withOrg(ctx.org.id, async (tx) => {
    const [r] = await tx
      .select({ document: advisoryRevisions.document, trackingId: securityAdvisories.trackingId })
      .from(advisoryRevisions)
      .innerJoin(securityAdvisories, eq(securityAdvisories.id, advisoryRevisions.advisoryId))
      .where(and(eq(advisoryRevisions.advisoryId, id), eq(advisoryRevisions.version, version)));
    return r;
  });
  if (!row) return NextResponse.json({ error: "not_found" }, { status: 404 });
  return new NextResponse(JSON.stringify(row.document, null, 2), {
    headers: { "content-type": "application/json", "content-disposition": `attachment; filename="${csafFileName(row.trackingId)}"` },
  });
}
