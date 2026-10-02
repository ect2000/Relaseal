import type { NextConfig } from "next";
// React needs eval() for dev-only debugging; production CSP never allows it.
const dev = process.env.NODE_ENV === "development";
const config: NextConfig = {
  poweredByHeader: false,
  // Docker images build a self-contained server (NEXT_OUTPUT=standalone); Vercel ignores it.
  ...(process.env.NEXT_OUTPUT === "standalone" ? { output: "standalone" as const } : {}),
  // Sigstore verification must run on the unbundled packages (bundling breaks checkpoint parsing).
  serverExternalPackages: ["sigstore", "@sigstore/verify", "@sigstore/core", "@sigstore/bundle", "@sigstore/tuf", "@sigstore/sign", "tuf-js"],
  // SBOM uploads; Vercel caps request bodies at 4.5 MB, larger SBOMs come in as release assets.
  experimental: { serverActions: { bodySizeLimit: "4.5mb" } },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=()",
          },
          {
            key: "Strict-Transport-Security",
            value: "max-age=31536000; includeSubDomains",
          },
          {
            key: "Content-Security-Policy",
            value:
              `default-src 'self'; script-src 'self' 'unsafe-inline'${dev ? " 'unsafe-eval'" : ""} https://va.vercel-scripts.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://vitals.vercel-insights.com https://*.i.posthog.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`,
          },
        ],
      },
    ];
  },
};
export default config;
