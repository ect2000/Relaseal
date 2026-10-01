// Cryptographic verification of Sigstore bundles with sigstore-js: Fulcio certificate
// chain (or key), Rekor transparency-log inclusion and signed timestamps, against the
// public-good Sigstore trust root (TUF, cached on disk).
import "server-only";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { verify as sigstoreVerify, type Bundle } from "sigstore";

export interface VerificationResult {
  verified: boolean;
  error: string | null;
  identity: string | null;
  issuer: string | null;
}

export async function verifyBundle(bundle: Record<string, unknown>, artifact?: Buffer): Promise<VerificationResult> {
  try {
    const opts = { tufCachePath: join(tmpdir(), "relaseal-sigstore-tuf"), timeout: 15000 };
    const signer = artifact ? await sigstoreVerify(bundle as unknown as Bundle, artifact, opts) : await sigstoreVerify(bundle as unknown as Bundle, opts);
    return {
      verified: true,
      error: null,
      identity: signer.identity?.subjectAlternativeName ?? null,
      issuer: signer.identity?.extensions?.issuer ?? null,
    };
  } catch (e) {
    const msg = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
    return { verified: false, error: msg.slice(0, 1000), identity: null, issuer: null };
  }
}
