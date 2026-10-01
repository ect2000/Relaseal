// Product cybersecurity risk register. Methodology is the organization's own: Relaseal
// stores impact and likelihood on a configurable 1–5 scale and computes their product
// for sorting only. No legally mandated scoring algorithm is implied.
import { and, desc, eq, inArray, sql } from "drizzle-orm";
import type { Tx } from "../db/client";
import { risks, riskRevisions } from "../db/schema";
import { contentDigest } from "../domain/canonical";
import { assertProduct, audit, ServiceError, type Actor } from "./core";

export const TREATMENTS = ["mitigate", "accept", "transfer", "avoid"] as const;
export const DEFAULT_METHOD = "Impact × likelihood, 1–5 each (organization methodology)";

export interface RiskContent {
  title: string;
  asset: string;
  threat: string;
  scenario: string;
  impact: number;
  likelihood: number;
  existingControls: string;
  mitigation: string;
  treatment: (typeof TREATMENTS)[number];
  residualImpact: number;
  residualLikelihood: number;
  owner: string;
  requirements: string[];
  methodology: string;
}

function clean(input: Partial<Record<keyof RiskContent, unknown>>): RiskContent {
  const s = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");
  const n = (v: unknown) => {
    const x = Number(v);
    return Number.isInteger(x) && x >= 1 && x <= 5 ? x : NaN;
  };
  const c: RiskContent = {
    title: s(input.title, 200),
    asset: s(input.asset, 500),
    threat: s(input.threat, 1000),
    scenario: s(input.scenario, 4000),
    impact: n(input.impact),
    likelihood: n(input.likelihood),
    existingControls: s(input.existingControls, 4000),
    mitigation: s(input.mitigation, 4000),
    treatment: (TREATMENTS as readonly string[]).includes(String(input.treatment)) ? (input.treatment as RiskContent["treatment"]) : "mitigate",
    residualImpact: n(input.residualImpact),
    residualLikelihood: n(input.residualLikelihood),
    owner: s(input.owner, 200),
    requirements: Array.isArray(input.requirements) ? (input.requirements as unknown[]).map(String).filter((x) => /^CRA-[A-Z0-9-]+$/.test(x)).slice(0, 30) : [],
    methodology: s(input.methodology, 300) || DEFAULT_METHOD,
  };
  if (c.title.length < 3) throw new ServiceError("Give the risk a title.");
  if (!c.asset || !c.threat) throw new ServiceError("Describe the asset and the threat.");
  for (const k of ["impact", "likelihood", "residualImpact", "residualLikelihood"] as const)
    if (Number.isNaN(c[k])) throw new ServiceError("Impact and likelihood must be whole numbers from 1 to 5.");
  return c;
}

export async function saveRisk(tx: Tx, actor: Actor, productId: string, riskId: string | null, input: Partial<Record<keyof RiskContent, unknown>>) {
  if (!actor.userId) throw new ServiceError("Sign in required.", "forbidden");
  const content = clean(input);
  const digest = contentDigest(content);
  let risk;
  if (riskId) {
    [risk] = await tx.select().from(risks).where(and(eq(risks.id, riskId), eq(risks.productId, productId))).for("update");
    if (!risk) throw new ServiceError("Risk not found.", "not_found");
    const revision = risk.currentRevision + 1;
    await tx.insert(riskRevisions).values({ organizationId: actor.orgId, riskId: risk.id, revision, content: content as unknown as Record<string, unknown>, digest, actorUserId: actor.userId });
    await tx.update(risks).set({ currentRevision: revision, status: "draft", updatedAt: new Date() }).where(eq(risks.id, risk.id));
    await audit(tx, actor, "risk.revised", "risk", risk.id, { revision, digest });
  } else {
    await assertProduct(tx, productId);
    await tx.execute(sql`select pg_advisory_xact_lock(hashtextextended(${`risk-key:${productId}`}, 0))`);
    const [{ n }] = await tx.select({ n: sql<number>`count(*)::int` }).from(risks).where(eq(risks.productId, productId));
    [risk] = await tx.insert(risks).values({ organizationId: actor.orgId, productId, key: `R-${String(n + 1).padStart(3, "0")}` }).returning();
    await tx.insert(riskRevisions).values({ organizationId: actor.orgId, riskId: risk.id, revision: 1, content: content as unknown as Record<string, unknown>, digest, actorUserId: actor.userId });
    await audit(tx, actor, "risk.created", "risk", risk.id, { key: risk.key, digest });
  }
  return risk;
}

export async function setRiskStatus(tx: Tx, actor: Actor, riskId: string, status: "in_review" | "retired" | "draft") {
  const rows = await tx.update(risks).set({ status, updatedAt: new Date() }).where(eq(risks.id, riskId)).returning({ id: risks.id });
  if (!rows.length) throw new ServiceError("Risk not found.", "not_found");
  await audit(tx, actor, `risk.${status}`, "risk", riskId);
}

export async function riskRegister(tx: Tx, productId: string) {
  const list = await tx.select().from(risks).where(eq(risks.productId, productId)).orderBy(risks.key);
  if (!list.length) return [];
  const revs = await tx.select().from(riskRevisions).where(inArray(riskRevisions.riskId, list.map((r) => r.id))).orderBy(desc(riskRevisions.revision));
  return list.map((r) => {
    const history = revs.filter((v) => v.riskId === r.id);
    const current = history.find((v) => v.revision === r.currentRevision)!;
    const c = current.content as unknown as RiskContent;
    return { ...r, current, content: c, inherent: c.impact * c.likelihood, residual: c.residualImpact * c.residualLikelihood, history };
  });
}
