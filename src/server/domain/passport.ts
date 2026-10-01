import { contentDigest } from "./canonical";

export const PASSPORT_SCHEMA = "relaseal.passport/v1";

export interface DigestEvidence {
  type: string;
  source: string;
  externalId: string;
  contentHash: string;
}

export interface DigestBasis {
  schema: typeof PASSPORT_SCHEMA;
  product: string;
  release: { version: string; tag: string | null; commit: string | null };
  /** Evidence requirements in force: weakening the policy invalidates approvals. */
  policy: string[];
  evidence: DigestEvidence[];
}

/**
 * The passport digest covers release identity plus the content hash of every
 * active evidence record except approvals (an approval signs the digest, so it
 * cannot be part of it). Capture timestamps are deliberately excluded: re-capturing
 * identical content does not change the digest, changing content always does.
 */
export function digestBasis(input: {
  productId: string;
  version: string;
  tag: string | null;
  commit: string | null;
  policy?: readonly string[];
  evidence: DigestEvidence[];
}): DigestBasis {
  const evidence = input.evidence
    .filter((e) => e.type !== "APPROVAL")
    .map((e) => ({ type: e.type, source: e.source, externalId: e.externalId, contentHash: e.contentHash }))
    .sort((a, b) => {
      const ka = `${a.type}\u0000${a.source}\u0000${a.externalId}`,
        kb = `${b.type}\u0000${b.source}\u0000${b.externalId}`;
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
  return {
    schema: PASSPORT_SCHEMA,
    product: input.productId,
    release: { version: input.version, tag: input.tag, commit: input.commit },
    policy: [...(input.policy ?? [])].sort(),
    evidence,
  };
}

export function passportDigest(basis: DigestBasis): string {
  return contentDigest(basis);
}
