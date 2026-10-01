// Coordinated vulnerability disclosure: per-organization policy, public intake of
// vulnerability reports, and triage into incident cases.
import "server-only";
import { createHash } from "node:crypto";
import { and, desc, eq, isNull } from "drizzle-orm";
import { systemDb, withOrg, type Tx } from "../db/client";
import { disclosurePolicies, organizations, products, vulnerabilityReports } from "../db/schema";
import { appSecret } from "../env";
import type { CvdPolicy } from "../compliance/cvd";
import { audit, ServiceError, type Actor } from "./core";
import { createIncident } from "./incidents";
import { emitEvent } from "./events";

const DEFAULTS: CvdPolicy = {
  contactEmail: null,
  contactUrl: null,
  encryptionUrl: null,
  websiteUrl: null,
  languages: "es, en",
  acknowledgeDays: 5,
  triageDays: 10,
  disclosureDays: 90,
  safeHarbor: true,
  intakeEnabled: true,
  extraTextEs: "",
  extraTextEn: "",
};

export async function getPolicy(tx: Tx): Promise<CvdPolicy & { published: boolean; updatedAt: Date | null }> {
  const [p] = await tx.select().from(disclosurePolicies).limit(1);
  return p ? { ...p, updatedAt: p.updatedAt } : { ...DEFAULTS, published: false, updatedAt: null };
}

const email = (v: string) => /^[^\s@<>]{1,64}@[^\s@<>]{1,250}\.[A-Za-z]{2,}$/.test(v);
function httpsUrl(v: string, field: string) {
  try {
    const u = new URL(v);
    if (u.protocol !== "https:") throw new Error();
    return u.toString();
  } catch {
    throw new ServiceError(`${field} must be an https URL.`);
  }
}

export async function savePolicy(tx: Tx, actor: Actor, input: Partial<CvdPolicy> & { published: boolean }) {
  const clean: CvdPolicy & { published: boolean } = {
    ...DEFAULTS,
    published: input.published,
    contactEmail: input.contactEmail?.trim() || null,
    contactUrl: input.contactUrl?.trim() ? httpsUrl(input.contactUrl.trim(), "Contact URL") : null,
    encryptionUrl: input.encryptionUrl?.trim() ? httpsUrl(input.encryptionUrl.trim(), "Encryption key URL") : null,
    websiteUrl: input.websiteUrl?.trim() ? httpsUrl(input.websiteUrl.trim(), "Website") : null,
    languages: (input.languages ?? DEFAULTS.languages).replace(/[^a-zA-Z, -]/g, "").slice(0, 100) || DEFAULTS.languages,
    acknowledgeDays: Math.min(30, Math.max(1, Math.round(input.acknowledgeDays ?? DEFAULTS.acknowledgeDays))),
    triageDays: Math.min(90, Math.max(1, Math.round(input.triageDays ?? DEFAULTS.triageDays))),
    disclosureDays: Math.min(365, Math.max(7, Math.round(input.disclosureDays ?? DEFAULTS.disclosureDays))),
    safeHarbor: input.safeHarbor ?? true,
    intakeEnabled: input.intakeEnabled ?? true,
    extraTextEs: (input.extraTextEs ?? "").slice(0, 8000),
    extraTextEn: (input.extraTextEn ?? "").slice(0, 8000),
  };
  if (clean.contactEmail && !email(clean.contactEmail)) throw new ServiceError("Enter a valid contact email.");
  if (clean.published && !clean.contactEmail && !clean.contactUrl && !clean.intakeEnabled)
    throw new ServiceError("A published policy needs at least one contact channel (Art 13(17) single point of contact).");
  const values = { ...clean, updatedBy: actor.userId, updatedAt: new Date() };
  await tx
    .insert(disclosurePolicies)
    .values({ organizationId: actor.orgId, ...values })
    .onConflictDoUpdate({ target: disclosurePolicies.organizationId, set: values });
  await audit(tx, actor, "disclosure.policy_saved", "organization", actor.orgId, { published: clean.published, intake: clean.intakeEnabled });
}

/** Public lookup (no tenant context): only organizations that published a policy. */
export async function publicOrganization(slug: string) {
  if (!/^[a-z0-9-]{2,80}$/.test(slug)) return null;
  const [row] = await systemDb()
    .select({ id: organizations.id, name: organizations.name, slug: organizations.slug, policy: disclosurePolicies })
    .from(organizations)
    .innerJoin(disclosurePolicies, eq(disclosurePolicies.organizationId, organizations.id))
    .where(and(eq(organizations.slug, slug), eq(disclosurePolicies.published, true)))
    .limit(1);
  if (!row) return null;
  const prods = await withOrg(row.id, (tx) => tx.select({ id: products.id, name: products.name }).from(products).where(isNull(products.archivedAt)).orderBy(products.name));
  return { ...row, products: prods };
}

export const ipHash = (ip: string) => createHash("sha256").update(`${appSecret()}:report-ip:${ip}`).digest("hex").slice(0, 32);

/** Public intake: stores the report in the organization's inbox and notifies its team. */
export async function submitVulnerabilityReport(
  orgId: string,
  input: { productId?: string | null; productText?: string; reporterName?: string; reporterEmail: string; title: string; description: string; disclosureConsent?: boolean },
  ip: string,
) {
  const reporterEmail = input.reporterEmail.trim().slice(0, 320);
  if (!email(reporterEmail)) throw new ServiceError("Enter a valid email so the team can reply.");
  const title = input.title.trim().slice(0, 200);
  const description = input.description.trim().slice(0, 20000);
  if (title.length < 3) throw new ServiceError("Add a short title.");
  if (description.length < 10) throw new ServiceError("Describe the vulnerability.");
  return withOrg(orgId, async (tx) => {
    let productId: string | null = null;
    if (input.productId) {
      const [p] = await tx.select({ id: products.id }).from(products).where(eq(products.id, input.productId)).limit(1);
      productId = p?.id ?? null;
    }
    const [row] = await tx
      .insert(vulnerabilityReports)
      .values({
        organizationId: orgId,
        productId,
        productText: (input.productText ?? "").trim().slice(0, 200),
        reporterName: (input.reporterName ?? "").trim().slice(0, 200),
        reporterEmail,
        title,
        description,
        disclosureConsent: Boolean(input.disclosureConsent),
        sourceIpHash: ipHash(ip),
      })
      .returning({ id: vulnerabilityReports.id });
    await emitEvent(tx, orgId, "vulnerability.reported", { reportId: row.id, title, productId });
    return row.id;
  });
}

export async function listReports(tx: Tx) {
  return tx
    .select({ report: vulnerabilityReports, product: products.name })
    .from(vulnerabilityReports)
    .leftJoin(products, eq(products.id, vulnerabilityReports.productId))
    .orderBy(desc(vulnerabilityReports.receivedAt))
    .limit(200);
}

export async function setReportStatus(tx: Tx, actor: Actor, id: string, status: "acknowledged" | "triaged" | "rejected") {
  const rows = await tx.update(vulnerabilityReports).set({ status }).where(eq(vulnerabilityReports.id, id)).returning({ id: vulnerabilityReports.id });
  if (!rows.length) throw new ServiceError("Report not found.", "not_found");
  await audit(tx, actor, `disclosure.report_${status}`, "vulnerability_report", id, {});
}

/** Opens a vulnerability case from a report (awareness = when the report was received). */
export async function openCaseFromReport(tx: Tx, actor: Actor, id: string, kind: "vulnerability_case" | "actively_exploited_vulnerability") {
  const [r] = await tx.select().from(vulnerabilityReports).where(eq(vulnerabilityReports.id, id)).limit(1);
  if (!r) throw new ServiceError("Report not found.", "not_found");
  if (r.incidentId) throw new ServiceError("A case is already open for this report.", "conflict");
  const inc = await createIncident(tx, actor, {
    kind,
    title: r.title,
    awareAt: r.receivedAt.toISOString(),
    summary: `Reported through the CVD channel${r.reporterName ? ` by ${r.reporterName}` : ""} (${r.reporterEmail}).\n\n${r.description}`.slice(0, 8000),
  });
  await tx.update(vulnerabilityReports).set({ status: "case_opened", incidentId: inc.id }).where(eq(vulnerabilityReports.id, id));
  await audit(tx, actor, "disclosure.case_opened", "vulnerability_report", id, { incidentId: inc.id });
  return inc;
}
