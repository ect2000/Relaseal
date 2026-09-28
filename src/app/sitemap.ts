import type { MetadataRoute } from "next";
import { siteUrl } from "@/lib/site";
export default function sitemap(): MetadataRoute.Sitemap {
  return ["", "/pilot", "/cra", "/privacy", "/imprint"].map((p) => ({
    url: `${siteUrl()}${p}`,
    changeFrequency: "monthly",
    priority: p ? 0.6 : 1,
  }));
}
