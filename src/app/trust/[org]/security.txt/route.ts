import { NextResponse } from "next/server";
import { productConfigured } from "@/server/env";
import { publicOrganization } from "@/server/services/disclosure";
import { securityTxt } from "@/server/compliance/cvd";
import { siteUrl } from "@/lib/site";

/** RFC 9116 security.txt; customers redirect /.well-known/security.txt here. */
export async function GET(_req: Request, { params }: { params: Promise<{ org: string }> }) {
  if (!productConfigured()) return new NextResponse("Not found", { status: 404 });
  const { org: slug } = await params;
  const org = await publicOrganization(slug);
  if (!org) return new NextResponse("Not found", { status: 404 });
  const base = `${siteUrl()}/trust/${slug}`;
  const p = org.policy;
  const body = securityTxt(p, {
    policy: `${base}/security`,
    intake: p.intakeEnabled ? `${base}/security#report` : null,
    advisories: `${base}/advisories`,
    canonical: p.websiteUrl ? `${p.websiteUrl.replace(/\/$/, "")}/.well-known/security.txt` : `${base}/security.txt`,
  });
  return new NextResponse(body, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
}
