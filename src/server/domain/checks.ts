// Heuristic classification of CI check runs. Deterministic and visible in the UI,
// so users can see why a check counts as a security test.
const SECURITY =
  /\b(codeql|code[- ]?scanning|semgrep|snyk|trivy|grype|gosec|bandit|brakeman|sonar|scorecard|dependency[- ]?review|osv[- ]?scanner|zap|dast|sast|secret[- ]?scan|gitleaks|trufflehog|security|audit|vuln|sca)\b/i;
const TEST = /\b(test|tests|spec|e2e|integration|unit|playwright|cypress|jest|pytest|vitest)\b/i;
const BUILD = /\b(build|compile|package|release|publish|docker|image|bundle)\b/i;

export type CheckCategory = "security" | "test" | "build" | "other";

export function classifyCheck(name: string, appName?: string | null): CheckCategory {
  const s = `${name} ${appName ?? ""}`;
  if (SECURITY.test(s)) return "security";
  if (TEST.test(s)) return "test";
  if (BUILD.test(s)) return "build";
  return "other";
}
