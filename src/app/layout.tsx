import type { Metadata } from "next";
import { Analytics } from "@vercel/analytics/next";
import { Attribution } from "@/components/ui";
import { siteUrl } from "@/lib/site";
import "./globals.css";
export const metadata: Metadata = {
  metadataBase: new URL(siteUrl()),
  title: {
    default: "Relaseal — CRA Evidence for Every Software Release",
    template: "%s | Relaseal",
  },
  description:
    "Turn repositories, builds, SBOMs and security signals into traceable evidence for every software release.",
  openGraph: {
    title: "Relaseal — Evidence for every release.",
    description: "CRA evidence. Generated from every release.",
    type: "website",
    siteName: "Relaseal",
  },
  twitter: { card: "summary_large_image" },
  robots: { index: true, follow: true },
};
export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <a className="skip-link" href="#main">
          Skip to content
        </a>
        {children}
        <Attribution />
        <Analytics />
      </body>
    </html>
  );
}
