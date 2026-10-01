import { NextResponse } from "next/server";
import { generateServiceProviderMetadata } from "@node-saml/node-saml";
import { samlAcsUrl, samlSpEntityId } from "@/server/auth/sso";

/** SAML service-provider metadata for the organization's IdP configuration. */
export async function GET(_req: Request, { params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  if (!/^[a-z0-9-]{2,80}$/.test(slug)) return new NextResponse("Not found", { status: 404 });
  const xml = generateServiceProviderMetadata({
    issuer: samlSpEntityId(slug),
    callbackUrl: samlAcsUrl(slug),
    identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    wantAssertionsSigned: true,
    decryptionPvk: null,
    privateKey: null,
  } as unknown as Parameters<typeof generateServiceProviderMetadata>[0]);
  return new NextResponse(xml, { headers: { "content-type": "application/samlmetadata+xml; charset=utf-8" } });
}
