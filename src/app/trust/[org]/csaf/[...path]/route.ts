import { NextResponse } from "next/server";
import { createHash } from "node:crypto";
import { productConfigured } from "@/server/env";
import { publicOrganization } from "@/server/services/disclosure";
import { publicAdvisories } from "@/server/services/advisories";
import { csafFileName } from "@/server/compliance/csaf";
import { siteUrl } from "@/lib/site";

/**
 * CSAF 2.0 distribution (section 7): provider-metadata.json and a TLP:WHITE directory
 * with index.txt, changes.csv, documents and their SHA-256/SHA-512 files. Role
 * csaf_publisher (documents are not OpenPGP-signed).
 */
export async function GET(_req: Request, { params }: { params: Promise<{ org: string; path: string[] }> }) {
  if (!productConfigured()) return new NextResponse("Not found", { status: 404 });
  const { org: slug, path } = await params;
  const org = await publicOrganization(slug);
  if (!org) return new NextResponse("Not found", { status: 404 });
  const base = `${siteUrl()}/trust/${slug}/csaf`;
  const list = await publicAdvisories(org.id);
  const entries = list.map((a) => {
    const year = new Date(a.initial ?? a.current ?? Date.now()).getUTCFullYear();
    return { rel: `${year}/${csafFileName(a.trackingId)}`, current: a.current, body: JSON.stringify(a.document, null, 2) };
  });
  const text = (body: string, type = "text/plain; charset=utf-8") => new NextResponse(body, { headers: { "content-type": type, "cache-control": "public, max-age=300" } });
  const joined = path.join("/");

  if (joined === "provider-metadata.json") {
    const latest = list[0]?.current ?? new Date();
    return text(
      JSON.stringify(
        {
          canonical_url: `${base}/provider-metadata.json`,
          distributions: [{ directory_url: `${base}/white/` }],
          last_updated: new Date(latest).toISOString().replace(/\.\d{3}Z$/, "Z"),
          list_on_CSAF_aggregators: true,
          metadata_version: "2.0",
          mirror_on_CSAF_aggregators: true,
          publisher: { category: "vendor", name: org.name, namespace: org.policy.websiteUrl ?? `${siteUrl()}/trust/${slug}` },
          role: "csaf_publisher",
        },
        null,
        2,
      ),
      "application/json",
    );
  }
  if (joined === "white/index.txt") return text(entries.map((e) => e.rel).join("\n") + (entries.length ? "\n" : ""));
  if (joined === "white/changes.csv")
    return text(entries.map((e) => `"${e.rel}","${new Date(e.current ?? Date.now()).toISOString().replace(/\.\d{3}Z$/, "Z")}"`).join("\n") + (entries.length ? "\n" : ""), "text/csv; charset=utf-8");
  const m = /^white\/(\d{4}\/[+\-a-z0-9_]+\.json)(\.sha256|\.sha512)?$/.exec(joined);
  if (m) {
    const e = entries.find((x) => x.rel === m[1]);
    if (!e) return new NextResponse("Not found", { status: 404 });
    if (!m[2]) return text(e.body, "application/json");
    const algo = m[2] === ".sha256" ? "sha256" : "sha512";
    return text(`${createHash(algo).update(e.body).digest("hex")}  ${m[1].split("/")[1]}\n`);
  }
  return new NextResponse("Not found", { status: 404 });
}
