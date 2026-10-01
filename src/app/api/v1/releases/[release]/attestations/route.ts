import type { NextRequest } from "next/server";
import { handleApi, apiError, readBodyCapped, UUID } from "@/server/http/api";
import { recordAttestation } from "@/server/services/supply-chain";
import { ServiceError } from "@/server/services/core";

/**
 * POST /api/v1/releases/{id}/attestations — upload Sigstore bundles (cosign --bundle,
 * cosign attest --new-bundle-format, gh attestation download, npm provenance). Body: one
 * bundle, {"bundles":[…]}, or JSON lines. Relaseal verifies each against the public-good
 * Sigstore trust root and matches it to the release commit and artifact digests.
 */
export async function POST(req: NextRequest, { params }: { params: Promise<{ release: string }> }) {
  const { release } = await params;
  if (!UUID.test(release)) return apiError(404, "not_found");
  return handleApi(req, "write", async (_p, actor) => {
    const raw = (await readBodyCapped(req, 8 * 1024 * 1024)).trim();
    let items: unknown[];
    try {
      if (raw.startsWith("{") && raw.includes("\n{")) items = raw.split(/\n+/).filter(Boolean).map((l) => JSON.parse(l));
      else {
        const v = JSON.parse(raw) as { bundles?: unknown[] } | unknown[];
        items = Array.isArray(v) ? v : Array.isArray((v as { bundles?: unknown[] }).bundles) ? (v as { bundles: unknown[] }).bundles : [v];
      }
    } catch {
      throw new ServiceError("The body must be a Sigstore bundle in JSON (or JSON lines).");
    }
    if (!items.length || items.length > 20) throw new ServiceError("Send between 1 and 20 bundles.");
    const out = [];
    for (const b of items) {
      const r = await recordAttestation(actor, release, b, "api");
      out.push({ id: r.id, kind: r.kind, predicateType: r.predicateType, verified: r.verified, verificationError: r.verificationError, signer: r.signerIdentity, sourceCommit: r.sourceCommit, commitMatches: r.commitMatches, subjectMatches: r.subjectMatches, duplicate: r.duplicate });
    }
    return { attestations: out };
  });
}
