// Data for a public share link: the passport plus the documents the link includes.
import "server-only";
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import { systemDb, withOrg } from "../db/client";
import { advisoryRevisions, conformityDeclarations, organizations, securityAdvisories } from "../db/schema";
import { loadPassport } from "./passport";
import { approvalsFor } from "./approvals";
import { resolveShare } from "./shares";

export async function shareView(token: string, countView = true) {
  const r = await resolveShare(token, countView);
  if (!r || !r.releaseId) return null;
  const { link, releaseId } = r;
  const [org] = await systemDb().select({ name: organizations.name }).from(organizations).where(eq(organizations.id, link.organizationId));
  return withOrg(link.organizationId, async (tx) => {
    const passport = await loadPassport(tx, releaseId);
    const advisories = await tx
      .select({ id: securityAdvisories.id, trackingId: securityAdvisories.trackingId, title: securityAdvisories.title, version: securityAdvisories.version, status: securityAdvisories.status, current: securityAdvisories.currentReleaseDate, document: advisoryRevisions.document })
      .from(securityAdvisories)
      .innerJoin(advisoryRevisions, and(eq(advisoryRevisions.advisoryId, securityAdvisories.id), eq(advisoryRevisions.version, securityAdvisories.version)))
      .where(and(eq(securityAdvisories.published, true), inArray(securityAdvisories.tlp, ["WHITE", "GREEN"]), sql`${releaseId}::uuid = any(${securityAdvisories.releaseIds})`))
      .orderBy(desc(securityAdvisories.currentReleaseDate));
    let declaration: { content: Record<string, string>; digest: string } | null = null;
    if (link.includeDeclaration) {
      const [d] = await tx.select().from(conformityDeclarations).where(eq(conformityDeclarations.productId, link.productId)).orderBy(desc(conformityDeclarations.revision)).limit(1);
      if (d) {
        const ap = await approvalsFor(tx, "conformity_declaration", d.id);
        if (ap[0]?.decision === "approved" && ap[0].subjectDigest === d.digest) declaration = { content: d.content, digest: d.digest };
      }
    }
    return { link, org: org?.name ?? "", passport, advisories, declaration };
  });
}
