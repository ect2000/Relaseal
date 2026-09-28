import { Landing } from "@/components/landing";
import { siteUrl } from "@/lib/site";
export const metadata = { alternates: { canonical: "/" } };
export default function Page() {
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{
          __html: JSON.stringify({
            "@context": "https://schema.org",
            "@type": "SoftwareApplication",
            name: "Relaseal",
            applicationCategory: "DeveloperApplication",
            operatingSystem: "Web",
            url: siteUrl(),
            description:
              "Release evidence infrastructure. Public interactive demo and founding pilot programme.",
          }).replace(/</g, "\\u003c"),
        }}
      />
      <Landing />
    </>
  );
}
