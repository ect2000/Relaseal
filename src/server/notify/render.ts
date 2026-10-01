// Pure rendering of notification emails (plain text).
type Payload = Record<string, unknown>;

/** Renders a short plain-text notification; returns null when not worth an email. */
export function render(type: string, p: Payload, orgName: string, base: string): { subject: string; text: string } | null {
  const footer = `\n\n— Relaseal · ${orgName}\nManage notifications in your organization settings.`;
  switch (type) {
    case "vulnerability.detected": {
      const findings = (p.findings as { vulnerability: string; component: string; version: string; severity: string }[]) ?? [];
      const serious = findings.filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH");
      if (!serious.length) return null;
      return {
        subject: `[Relaseal] ${serious.length} critical/high finding(s) in release ${p.version}`,
        text: `New vulnerability findings need a decision:\n\n${serious
          .slice(0, 20)
          .map((f) => `- ${f.severity} ${f.vulnerability} in ${f.component}@${f.version}`)
          .join("\n")}\n\nReview: ${base}${footer}`,
      };
    }
    case "incident.created":
      return {
        subject: `[Relaseal] Incident ${p.reference} opened: ${p.title}`,
        text: `A ${String(p.kind).replace(/_/g, " ")} case was opened (aware ${p.awareAt}).\nArticle 14 deadlines start at awareness: early warning within 24 hours.\n\nOpen the case: ${base}/incidents/${p.incidentId}${footer}`,
      };
    case "incident.deadline_approaching":
      return {
        subject: `[Relaseal] ${p.reference}: ${p.stage} due ${p.due}`,
        text: `The ${p.stage} for ${p.reference} (${p.reference_article}) is due ${p.due} and has not been recorded as submitted.\n\nOpen the case: ${base}/incidents/${p.incidentId}${footer}`,
      };
    case "repositories.discovered": {
      const names = (p.repositories as string[]) ?? [];
      const count = Number(p.count) || names.length;
      return {
        subject: `[Relaseal] ${count} new repositor${count === 1 ? "y" : "ies"} in ${p.connection}`,
        text: `Relaseal found ${count} repositor${count === 1 ? "y" : "ies"} not tracked yet:\n\n${names.map((n) => `- ${n}`).join("\n")}${count > names.length ? `\n…and ${count - names.length} more` : ""}\n\nImport them with one click: ${base}/repositories${footer}`,
      };
    }
    case "vulnerability.reported":
      return {
        subject: `[Relaseal] New vulnerability report: ${p.title}`,
        text: `A vulnerability report arrived through your public disclosure channel. Acknowledge it within the time your policy promises and decide whether to open a case.

Review: ${base}/disclosure${footer}`,
      };
    case "support_period.expiring":
      return {
        subject: `[Relaseal] Support period of ${p.product} ends ${p.supportEnd}`,
        text: `The declared support period of ${p.product} ends on ${p.supportEnd}. Review the support policy and end-of-support communication.${footer}`,
      };
  }
  return null;
}

