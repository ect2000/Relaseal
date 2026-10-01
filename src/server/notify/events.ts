/** Event types that may trigger an email (rendering decides whether one is sent). */
export const NOTIFY_EVENTS = new Set<string>(["vulnerability.detected", "incident.created", "incident.deadline_approaching", "support_period.expiring", "repositories.discovered", "vulnerability.reported"]);
