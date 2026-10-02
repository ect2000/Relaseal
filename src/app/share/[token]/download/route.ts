import { NextResponse, type NextRequest } from "next/server";
import { and, desc, eq } from "drizzle-orm";
import { productConfigured } from "@/server/env";
import { withOrg } from "@/server/db/client";
import { sbomDocuments, sboms } from "@/server/db/schema";
import { shareView } from "@/server/services/share-view";
import { cyclonedxVex, passportExport } from "@/server/services/exports";
import { csafFileName } from "@/server/compliance/csaf";
import { clientIp, withinRateLimit } from "@/server/auth/session";

const safe = (s: string) => s.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 120);

/** Downloads behind a share link: passport JSON, original SBOM, CycloneDX VEX, CSAF advisories. */
export async function GET(req: NextRequest, { params }: { params: Promise<{ token: string }> }) {
  if (!productConfigured()) return NextResponse.json({ error: "not_found" }, { status: 404 });
  if (!(await withinRateLimit(`share-dl:${await clientIp()}`, 120, 3600))) return NextResponse.json({ error: "rate_limited" }, { status: 429 });
  const { token } = await params;
  const v = await shareView(token, false);
  if (!v) return NextResponse.json({ error: "not_found" }, { status: 404 });
  const kind = req.nextUrl.searchParams.get("kind");
  const base = safe(`${v.passport.product.slug}-${v.passport.release.version}`);
  const file = (body: string, name: string) =>
    new NextResponse(body, { headers: { "Content-Type": "application/json", "Content-Disposition": `attachment; filename="${name}"`, "Cache-Control": "no-store", "X-Robots-Tag": "noindex" } });
  if (kind === "passport") return file(JSON.stringify(passportExport(v.passport, { name: `Shared link: ${v.link.label}`, email: "" }), null, 2), `${base}.passport.json`);
  if (kind === "vex" && v.link.includeVex) return file(JSON.stringify(cyclonedxVex(v.passport), null, 2), `${base}.vex.cdx.json`);
  if (kind === "csaf") {
    const a = v.advisories.find((x) => x.id === req.nextUrl.searchParams.get("advisory"));
    if (a) return file(JSON.stringify(a.document, null, 2), csafFileName(a.trackingId));
  }
  if (kind === "sbom" && v.link.includeSbom) {
    const raw = await withOrg(v.link.organizationId, async (tx) => {
      const [s] = await tx.select().from(sboms).where(and(eq(sboms.releaseId, v.passport.release.id), eq(sboms.status, "parsed"))).orderBy(desc(sboms.createdAt)).limit(1);
      if (!s) return null;
      const [doc] = await tx.select().from(sbomDocuments).where(eq(sbomDocuments.sbomId, s.id));
      return doc ? { raw: doc.raw, ext: s.format === "cyclonedx" ? "cdx" : "spdx" } : null;
    });
    if (raw) return file(raw.raw, `${base}.${raw.ext}.json`);
  }
  return NextResponse.json({ error: "not_found" }, { status: 404 });
}
