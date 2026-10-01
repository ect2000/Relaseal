// Technical file workspace (Annex VII structure). Generated paragraphs are assembled
// deterministically from Relaseal data and each cites its source. Human text is kept
// separately per section. Versions are immutable; approval binds to a version digest.
import { and, desc, eq } from "drizzle-orm";
import type { Tx } from "../db/client";
import { evidence, products, releases, requirementMappings, technicalDocuments, technicalDocumentVersions } from "../db/schema";
import { CRA } from "../compliance/cra";
import { contentDigest } from "../domain/canonical";
import { sortReleases } from "../domain/versions";
import { audit, ServiceError, type Actor } from "./core";
import { supportHistory } from "./inventory";
import { riskRegister } from "./risks";
import { loadPassport } from "./passport";
import { approvalsFor } from "./approvals";

export interface Citation {
  type: "product" | "release" | "evidence" | "support_policy" | "risk" | "requirement" | "source";
  id: string;
  label: string;
}
export interface Paragraph {
  text: string;
  citations: Citation[];
}
export interface Section {
  key: string;
  title: string;
  reference: string;
  generated: Paragraph[];
  human: string;
  gaps: string[];
}

const SECTIONS: [string, string, string][] = [
  ["general", "General description of the product", "Annex VII(1)"],
  ["design", "Design, development, production and vulnerability handling", "Annex VII(2)"],
  ["risk", "Cybersecurity risk assessment", "Annex VII(3)"],
  ["support", "Information used to determine the support period", "Annex VII(4)"],
  ["standards", "Harmonised standards, common specifications or certification schemes applied", "Annex VII(5)"],
  ["tests", "Test reports", "Annex VII(6)"],
  ["doc", "EU declaration of conformity", "Annex VII(7)"],
  ["sbom", "Software bill of materials", "Annex VII(8)"],
];

const fmt = (d: Date | null | undefined) => (d ? d.toISOString().slice(0, 10) : "unknown date");

/** Builds the generated part of every section from current data. Pure apart from reads. */
export async function generateSections(tx: Tx, productId: string): Promise<Section[]> {
  const [product] = await tx.select().from(products).where(eq(products.id, productId));
  if (!product) throw new ServiceError("Product not found.", "not_found");
  const rels = sortReleases(await tx.select().from(releases).where(eq(releases.productId, productId)));
  const latest = rels[0] ? await loadPassport(tx, rels[0].id) : null;
  const docs = await tx
    .select()
    .from(evidence)
    .where(and(eq(evidence.productId, productId), eq(evidence.type, "DOCUMENT"), eq(evidence.status, "active")))
    .orderBy(desc(evidence.capturedAt));
  const docsOf = (...kinds: string[]) => docs.filter((d) => kinds.includes(String((d.normalized as { kind?: string }).kind)));
  const cite = (d: (typeof docs)[number]): Citation => ({ type: "evidence", id: d.id, label: d.title });
  const pc: Citation = { type: "product", id: product.id, label: `${product.name} product record` };
  const [policy] = await supportHistory(tx, productId);
  const register = await riskRegister(tx, productId);
  const mappings = await tx.select().from(requirementMappings).where(eq(requirementMappings.productId, productId));

  const s: Record<string, Section> = Object.fromEntries(
    SECTIONS.map(([key, title, reference]) => [key, { key, title, reference, generated: [], human: "", gaps: [] }]),
  );

  // (1) General description
  const g = s.general;
  g.generated.push({ text: `${product.name} is a ${product.productType.replace(/_/g, " ")} product${product.manufacturerName ? ` manufactured by ${product.manufacturerName}` : ""}.`, citations: [pc] });
  if (product.intendedPurpose) g.generated.push({ text: `Intended purpose: ${product.intendedPurpose}`, citations: [pc] });
  else g.gaps.push("Record the intended purpose on the product profile.");
  if (rels.length)
    g.generated.push({
      text: `Software versions tracked in Relaseal: ${rels.slice(0, 10).map((r) => `${r.version}${r.commitSha ? ` (commit ${r.commitSha.slice(0, 12)})` : ""}`).join(", ")}${rels.length > 10 ? `, and ${rels.length - 10} earlier` : ""}.`,
      citations: rels.slice(0, 10).map((r) => ({ type: "release" as const, id: r.id, label: r.version })),
    });
  const ui = docsOf("user_information");
  if (ui.length) g.generated.push({ text: `User information and instructions (Annex II) are provided in: ${ui.map((d) => d.title).join("; ")}.`, citations: ui.map(cite) });
  else g.gaps.push("Attach user information and instructions (Annex II).");
  g.gaps.push("For hardware products, add photographs or illustrations of external features, marking and internal layout.");

  // (2) Design, development, production, vulnerability handling
  const d = s.design;
  const design = docsOf("design");
  if (design.length) d.generated.push({ text: `Design and architecture documentation: ${design.map((x) => x.title).join("; ")}.`, citations: design.map(cite) });
  else d.gaps.push("Attach design / system architecture documentation.");
  if (latest) {
    const sbom = latest.sboms.find((x) => x.status === "parsed");
    if (sbom)
      d.generated.push({
        text: `A machine-readable SBOM (${sbom.format === "cyclonedx" ? "CycloneDX" : "SPDX"} ${sbom.specVersion ?? ""}, ${sbom.componentCount} components, SHA-256 ${sbom.rawSha256}) is maintained for release ${latest.release.version}.`,
        citations: latest.evidence.filter((e) => e.type === "SBOM").map((e) => ({ type: "evidence" as const, id: e.id, label: e.title })),
      });
    if (latest.latestScan)
      d.generated.push({
        text: `Components are correlated against ${latest.latestScan.provider.toUpperCase()} vulnerability data; the latest snapshot for ${latest.release.version} (${fmt(latest.latestScan.completedAt)}) contains ${latest.findings.length} finding(s), each with a recorded decision history.`,
        citations: latest.evidence.filter((e) => e.type === "VULNERABILITY_SCAN").map((e) => ({ type: "evidence" as const, id: e.id, label: e.title })),
      });
    const runs = [...new Set(latest.builds.map((b) => b.name))];
    if (runs.length)
      d.generated.push({
        text: `Release builds are produced by CI (${runs.slice(0, 5).join(", ")}); artifacts are recorded with SHA-256 digests (${latest.artifacts.filter((a) => a.hashes.length).length} for ${latest.release.version}).`,
        citations: latest.evidence.filter((e) => e.type === "CI_RUN").slice(0, 3).map((e) => ({ type: "evidence" as const, id: e.id, label: e.title })),
      });
  } else d.gaps.push("Track at least one release to describe production and vulnerability handling.");
  if (product.cvdPolicyUrl) d.generated.push({ text: `Coordinated vulnerability disclosure policy: ${product.cvdPolicyUrl}.`, citations: [pc] });
  else d.gaps.push("Record the CVD policy URL on the product profile.");
  if (product.securityContact) d.generated.push({ text: `Vulnerability reporting contact: ${product.securityContact}.`, citations: [pc] });
  else d.gaps.push("Record the vulnerability reporting contact.");
  const upd = docsOf("update_mechanism");
  if (upd.length) d.generated.push({ text: `Secure update distribution is described in: ${upd.map((x) => x.title).join("; ")}.`, citations: upd.map(cite) });
  else d.gaps.push("Attach the description of the secure update distribution mechanism.");

  // (3) Risk assessment
  const r = s.risk;
  const active = register.filter((x) => x.status !== "retired");
  if (active.length) {
    r.generated.push({
      text: `The product risk register contains ${active.length} risk(s), ${active.filter((x) => x.status === "approved").length} approved. Methodology: ${active[0].content.methodology}.`,
      citations: active.map((x) => ({ type: "risk" as const, id: x.id, label: `${x.key} ${x.content.title}` })),
    });
    for (const x of active.slice(0, 25))
      r.generated.push({
        text: `${x.key} — ${x.content.title}: asset “${x.content.asset}”, threat “${x.content.threat}”. Inherent ${x.inherent}, treatment ${x.content.treatment}, residual ${x.residual}.${x.content.mitigation ? ` Mitigation: ${x.content.mitigation}` : ""}`,
        citations: [{ type: "risk", id: x.id, label: `${x.key} revision ${x.currentRevision}` }],
      });
  } else r.gaps.push("Record the product cybersecurity risk assessment in the risk register.");
  const partI = mappings.filter((m) => m.requirementId.startsWith("CRA-AI-P1-"));
  const na = partI.filter((m) => m.status === "NOT_APPLICABLE_WITH_REASON");
  if (partI.length)
    r.generated.push({
      text: `Applicability of Annex I Part I has been assessed for ${partI.length} requirement(s); ${na.length} marked not applicable with justification${na.length ? `: ${na.map((m) => `${m.requirementId} (${m.notApplicableReason})`).join("; ")}` : ""}.`,
      citations: partI.map((m) => ({ type: "requirement" as const, id: m.requirementId, label: m.requirementId })),
    });
  else r.gaps.push("Assess applicability of each Annex I Part I requirement on the compliance map.");

  // (4) Support period
  const sp = s.support;
  if (policy) {
    sp.generated.push({ text: `Support period: ${policy.supportStart} to ${policy.supportEnd}. Security update policy: ${policy.updatePolicy}`, citations: [{ type: "support_policy", id: policy.id, label: `Support policy recorded ${fmt(policy.createdAt)}` }] });
    if (policy.rationale) sp.generated.push({ text: `Basis for the support period: ${policy.rationale}`, citations: [{ type: "support_policy", id: policy.id, label: "Support rationale" }] });
    else sp.gaps.push("Record the information used to determine the support period.");
  } else sp.gaps.push("Define the support policy.");

  // (5) Standards
  s.standards.generated.push({
    text: "As of the catalogue date (2026-10-01) no harmonised standard references under Regulation (EU) 2024/2847 had been published in the Official Journal; list the standards, common specifications or certification schemes applied, or describe the solutions adopted.",
    citations: [{ type: "source", id: "CRA-SOURCES-12", label: "Commission implementation page (consulted 2026-10-01)" }],
  });
  s.standards.gaps.push("Describe standards applied or solutions adopted (human input required).");

  // (6) Tests
  const tests = docsOf("security_test", "penetration_test");
  if (tests.length) s.tests.generated.push({ text: `Test reports: ${tests.map((x) => x.title).join("; ")}.`, citations: tests.map(cite) });
  if (latest) {
    const sec = latest.checks.filter((c) => c.category === "security");
    if (sec.length)
      s.tests.generated.push({
        text: `Automated security checks for ${latest.release.version}: ${sec.map((c) => `${c.name} (${c.conclusion ?? c.status})`).join(", ")}.`,
        citations: latest.evidence.filter((e) => e.type === "CHECK_RUN").slice(0, 10).map((e) => ({ type: "evidence" as const, id: e.id, label: e.title })),
      });
  }
  if (!s.tests.generated.length) s.tests.gaps.push("Attach test reports verifying conformity with Annex I.");

  // (7) DoC
  const doc = docsOf("conformity");
  if (doc.length) s.doc.generated.push({ text: `EU declaration of conformity: ${doc.map((x) => x.title).join("; ")}.`, citations: doc.map(cite) });
  else s.doc.gaps.push("Attach a copy of the EU declaration of conformity once drawn up.");

  // (8) SBOM
  if (latest?.sboms.find((x) => x.status === "parsed"))
    s.sbom.generated.push({ text: `The SBOM for each tracked release is stored verbatim and can be exported from its Release Passport (latest: ${latest.release.version}).`, citations: [{ type: "release", id: latest.release.id, label: latest.release.version }] });
  else s.sbom.gaps.push("Import an SBOM for the current release.");

  return SECTIONS.map(([k]) => s[k]);
}

export async function technicalFile(tx: Tx, productId: string) {
  const [doc] = await tx.select().from(technicalDocuments).where(and(eq(technicalDocuments.productId, productId), eq(technicalDocuments.frameworkId, CRA.id)));
  const versions = doc ? await tx.select().from(technicalDocumentVersions).where(eq(technicalDocumentVersions.documentId, doc.id)).orderBy(desc(technicalDocumentVersions.version)) : [];
  const current = versions[0] ?? null;
  const approvals = current ? await approvalsFor(tx, "technical_document_version", current.id) : [];
  return { doc: doc ?? null, versions, current, approvals, approved: approvals[0]?.decision === "approved" && approvals[0].subjectDigest === current?.digest };
}

/** Saves a new immutable version: freshly generated paragraphs + the human text per section. */
export async function saveTechnicalFileVersion(tx: Tx, actor: Actor, productId: string, human: Record<string, string>, changeNote: string) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const sections = (await generateSections(tx, productId)).map((sec) => ({ ...sec, human: (human[sec.key] ?? "").trim().slice(0, 20000) }));
  let [doc] = await tx.select().from(technicalDocuments).where(and(eq(technicalDocuments.productId, productId), eq(technicalDocuments.frameworkId, CRA.id))).for("update");
  if (!doc) {
    const [p] = await tx.select({ name: products.name }).from(products).where(eq(products.id, productId));
    [doc] = await tx.insert(technicalDocuments).values({ organizationId: actor.orgId, productId, frameworkId: CRA.id, title: `Technical documentation — ${p.name}` }).returning();
  }
  const version = doc.currentVersion + 1;
  const digest = contentDigest({ document: doc.id, version, sections });
  const [v] = await tx
    .insert(technicalDocumentVersions)
    .values({ organizationId: actor.orgId, documentId: doc.id, version, sections, digest, changeNote: changeNote.trim().slice(0, 1000), actorUserId: actor.userId })
    .returning();
  await tx.update(technicalDocuments).set({ currentVersion: version }).where(eq(technicalDocuments.id, doc.id));
  await audit(tx, actor, "technical_file.version_saved", "technical_document_version", v.id, { productId, version, digest });
  return v;
}
