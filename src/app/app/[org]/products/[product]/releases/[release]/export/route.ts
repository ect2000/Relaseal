import { NextResponse, type NextRequest } from "next/server";
import { and, desc, eq } from "drizzle-orm";
import { requireOrg, actorFromCtx } from "@/server/auth/route-guard";
import { withOrg } from "@/server/db/client";
import { sbomDocuments, sboms } from "@/server/db/schema";
import { loadPassport } from "@/server/services/passport";
import { passportExport, cyclonedxVex } from "@/server/services/exports";
import { recordExport } from "@/server/services/governance";
import { ServiceError } from "@/server/services/core";

function filename(s: string) {
  return s.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 120);
}

export async function GET(req: NextRequest, { params }: { params: Promise<{ org: string; product: string; release: string }> }) {
  const { org, release } = await params;
  const ctx = await requireOrg(org);
  if (!ctx) return NextResponse.json({ error: "not_found" }, { status: 404 });
  if (!/^[0-9a-f-]{36}$/i.test(release)) return NextResponse.json({ error: "not_found" }, { status: 404 });
  // Exports write an audit record, so refuse cross-site initiated requests (CSRF via
  // top-level navigation would otherwise carry the Lax session cookie).
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") return NextResponse.json({ error: "cross_site" }, { status: 403 });
  const format = req.nextUrl.searchParams.get("format") ?? "json";
  try {
    return await withOrg(ctx.org.id, async (tx) => {
      const p = await loadPassport(tx, release);
      const base = filename(`${p.product.slug}-${p.release.version}`);
      const headers = (name: string, type: string) => ({
        "Content-Type": type,
        "Content-Disposition": `attachment; filename="${name}"`,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      if (format === "sbom") {
        const [s] = await tx.select().from(sboms).where(and(eq(sboms.releaseId, release), eq(sboms.status, "parsed"))).orderBy(desc(sboms.createdAt)).limit(1);
        if (!s) return NextResponse.json({ error: "no_sbom" }, { status: 404 });
        const [doc] = await tx.select().from(sbomDocuments).where(eq(sbomDocuments.sbomId, s.id));
        return new NextResponse(doc.raw, { headers: headers(`${base}.${s.format === "cyclonedx" ? "cdx" : "spdx"}.json`, "application/json") });
      }
      if (format === "vex") {
        const vex = cyclonedxVex(p);
        await recordExport(tx, actorFromCtx(ctx), release, p.digest, { format: "cyclonedx-vex", statements: vex.vulnerabilities.length });
        return new NextResponse(JSON.stringify(vex, null, 2), { headers: headers(`${base}.vex.cdx.json`, "application/vnd.cyclonedx+json") });
      }
      const doc = passportExport(p, ctx.user);
      await recordExport(tx, actorFromCtx(ctx), release, p.digest, { format: "relaseal.passport/v1", basis: p.basis });
      return new NextResponse(JSON.stringify(doc, null, 2), { headers: headers(`${base}.passport.json`, "application/json") });
    });
  } catch (e) {
    if (e instanceof ServiceError && e.code === "not_found") return NextResponse.json({ error: "not_found" }, { status: 404 });
    throw e;
  }
}
