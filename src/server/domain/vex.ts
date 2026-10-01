import type { OccurrenceStatus, Role } from "../db/schema";
import { can } from "./roles";

export type DecisionStatus = Exclude<OccurrenceStatus, "OPEN">;
export type VexStatus = "under_investigation" | "affected" | "not_affected" | "fixed";

/** OpenVEX / CycloneDX not_affected justifications (OpenVEX spelling). */
export const JUSTIFICATIONS = [
  "component_not_present",
  "vulnerable_code_not_present",
  "vulnerable_code_not_in_execute_path",
  "vulnerable_code_cannot_be_controlled_by_adversary",
  "inline_mitigations_already_exist",
] as const;
export type Justification = (typeof JUSTIFICATIONS)[number];

export const VEX_FOR: Record<DecisionStatus, VexStatus> = {
  UNDER_REVIEW: "under_investigation",
  AFFECTED: "affected",
  NOT_AFFECTED: "not_affected",
  FIXED: "fixed",
  // Accepting a risk does not make the product unaffected: it is affected with a
  // documented decision not to remediate now.
  ACCEPTED_RISK: "affected",
};

export const STATUS_LABEL: Record<OccurrenceStatus, string> = {
  OPEN: "Open",
  UNDER_REVIEW: "Under review",
  AFFECTED: "Affected",
  NOT_AFFECTED: "Not affected",
  FIXED: "Fixed",
  ACCEPTED_RISK: "Accepted risk",
};

export interface DecisionInput {
  status: DecisionStatus;
  justification?: string | null;
  statement: string;
  ticketUrl?: string | null;
}

export interface NormalizedDecision {
  status: DecisionStatus;
  vexStatus: VexStatus;
  justification: Justification | null;
  impactStatement: string | null;
  actionStatement: string | null;
  ticketUrl: string | null;
}

export class DecisionError extends Error {}

export function safeHttpUrl(input: string | null | undefined): string | null {
  if (!input) return null;
  try {
    const u = new URL(input);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return u.toString();
  } catch {
    return null;
  }
}

/** Validates a decision against workflow rules and the actor's role. Pure. */
export function normalizeDecision(input: DecisionInput, role: Role): NormalizedDecision {
  const statement = input.statement.trim();
  if (!can(role, "vuln.triage")) throw new DecisionError("Your role cannot record vulnerability decisions.");
  if ((input.status === "NOT_AFFECTED" || input.status === "ACCEPTED_RISK") && !can(role, "vuln.decide"))
    throw new DecisionError("Only Security, Admin or Owner roles can assert not affected or accept a risk.");
  if (!(input.status in VEX_FOR)) throw new DecisionError("Unknown decision status.");
  if (statement.length < 10) throw new DecisionError("Explain the decision (at least 10 characters).");
  if (statement.length > 4000) throw new DecisionError("Statement is too long.");
  const ticketUrl = input.ticketUrl ? safeHttpUrl(input.ticketUrl) : null;
  if (input.ticketUrl && !ticketUrl) throw new DecisionError("Ticket link must be an http(s) URL.");
  if (input.status === "NOT_AFFECTED") {
    const j = input.justification as Justification | undefined;
    if (!j || !JUSTIFICATIONS.includes(j)) throw new DecisionError("Not affected requires a VEX justification.");
    return { status: input.status, vexStatus: "not_affected", justification: j, impactStatement: statement, actionStatement: null, ticketUrl };
  }
  return { status: input.status, vexStatus: VEX_FOR[input.status], justification: null, impactStatement: null, actionStatement: statement, ticketUrl };
}

/** Whether an occurrence still needs a human decision. */
export function needsReview(status: OccurrenceStatus) {
  return status === "OPEN" || status === "UNDER_REVIEW";
}
