import type { Role } from "../db/schema";

export const ROLES: Role[] = ["OWNER", "ADMIN", "ENGINEER", "SECURITY", "VIEWER"];

export type Permission =
  | "org.manage" // members, integrations, settings
  | "product.write" // products, repositories, releases, SBOM uploads, evidence capture
  | "vuln.triage" // under review / affected / fixed
  | "vuln.decide" // not affected / accepted risk (VEX assertions)
  | "risk.review"
  | "release.approve"
  | "framework.manage" // requirement mappings, technical file, incidents
  | "framework.approve" // approve technical documentation, reporting packages
  | "read";

const MATRIX: Record<Role, Permission[]> = {
  OWNER: ["org.manage", "product.write", "vuln.triage", "vuln.decide", "risk.review", "release.approve", "framework.manage", "framework.approve", "read"],
  ADMIN: ["org.manage", "product.write", "vuln.triage", "vuln.decide", "risk.review", "release.approve", "framework.manage", "framework.approve", "read"],
  SECURITY: ["product.write", "vuln.triage", "vuln.decide", "risk.review", "release.approve", "framework.manage", "framework.approve", "read"],
  ENGINEER: ["product.write", "vuln.triage", "framework.manage", "read"],
  VIEWER: ["read"],
};

export function can(role: Role, permission: Permission): boolean {
  return MATRIX[role]?.includes(permission) ?? false;
}
