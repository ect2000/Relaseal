export interface ReleasePassport {
  id: string;
  organization: string;
  product: string;
  version: string;
  release_date: string;
  git_tag: string;
  commit_sha: string;
  build_id: string;
  artifact_hash: string;
  components: number;
  evidenceCount: number;
  completeness: number;
  status: string;
  previous_release: string;
  support_period: string;
}
export const organization = "Northstar Devices GmbH";
export const passport: ReleasePassport = {
  id: "rp-demo-4821",
  organization,
  product: "Northstar Agent",
  version: "v3.8.12",
  release_date: "21 Sep 2026",
  git_tag: "v3.8.12",
  commit_sha: "f83ac21",
  build_id: "#4821",
  artifact_hash:
    "sha256:d4f8a7e1206b389c9e17525b4f13ed86e91c32c9a558b7d42a814a35f782b619",
  components: 184,
  evidenceCount: 27,
  completeness: 92,
  status: "Released",
  previous_release: "v3.8.11",
  support_period: "September 2031 (demo)",
};
export const products = [
  {
    name: "Northstar Agent",
    type: "Desktop / local agent",
    version: "v3.8.12",
    evidence: "92%",
    reviews: 2,
    support: "Sep 2031",
    icon: "terminal",
  },
  {
    name: "Northstar Edge Gateway",
    type: "Connected product",
    version: "v2.4.0",
    evidence: "86%",
    reviews: 0,
    support: "Jun 2032",
    icon: "box",
  },
  {
    name: "Northstar Mobile Companion",
    type: "Mobile app",
    version: "v1.9.2",
    evidence: "78%",
    reviews: 0,
    support: "Mar 2030",
    icon: "phone",
  },
];
export const releases = [
  {
    version: "v3.8.12",
    product: "Northstar Agent",
    date: "21 Sep 2026",
    commit: "f83ac21",
    build: "#4821",
    completeness: 92,
  },
  {
    version: "v3.8.11",
    product: "Northstar Agent",
    date: "14 Sep 2026",
    commit: "e72bd90",
    build: "#4798",
    completeness: 89,
  },
  {
    version: "v3.8.10",
    product: "Northstar Agent",
    date: "07 Sep 2026",
    commit: "b91ec42",
    build: "#4750",
    completeness: 85,
  },
];
export const components = [
  {
    name: "openssl",
    version: "3.2.1",
    source: "System",
    license: "Apache-2.0",
    state: "Under review",
  },
  {
    name: "grpc-java",
    version: "1.65.0",
    source: "Maven",
    license: "Apache-2.0",
    state: "Reviewed",
  },
  {
    name: "jackson-databind",
    version: "2.17.2",
    source: "Maven",
    license: "Apache-2.0",
    state: "Reviewed",
  },
  {
    name: "zlib",
    version: "1.3.1",
    source: "System",
    license: "Zlib",
    state: "No demo findings",
  },
];
export const evidence = [
  ["Git commit", "Git repository", "f83ac21", "09:14", "Linked"],
  ["CI workflow run", "CI/CD", "build-4821", "09:16", "Passed"],
  ["SBOM", "CycloneDX", "sbom-demo-184", "09:18", "Generated"],
  ["Security test", "CI/CD", "test-demo-731", "09:20", "Passed"],
  ["Dependency scan", "Scanner", "scan-demo-220", "09:21", "Reviewed"],
  ["Risk acceptance", "Engineering", "risk-demo-014", "09:28", "Approved"],
  ["Approval", "Release team", "approval-demo-089", "09:32", "Approved"],
  ["Release notes", "Repository", "notes-demo-3812", "09:35", "Linked"],
  [
    "Artifact checksum",
    "Build system",
    "sha256:d4f8…b619",
    "09:36",
    "Verified",
  ],
];
export const changes = [
  "+4 dependencies added",
  "−2 dependencies removed",
  "1 vulnerability resolved",
  "1 dependency reviewed",
  "SBOM regenerated",
  "Security tests passed",
  "Release evidence updated",
];
export const vulnerability = {
  id: "CVE-2026-DEMO-001",
  status: "Under review",
  versions: ["v3.8.10", "v3.8.11", "v3.8.12"],
  decision: "Affected",
  mitigation: "Upgrade dependency in v3.8.13",
  evidence: [
    "SBOM",
    "Scanner finding",
    "Engineering ticket",
    "Risk decision",
    "Release fix (planned)",
  ],
};
export const productTypes = [
  "Desktop software",
  "Mobile application",
  "Self-hosted software",
  "SDK / library",
  "Developer tool",
  "Browser extension / plugin",
  "IoT / connected product",
  "Firmware",
  "Security product",
  "Other",
];
