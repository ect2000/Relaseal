// Provider catalog: what the UI offers, how repository input is parsed per provider,
// and how a client is built for a token connection.
import { AzureDevOpsProvider } from "./azure-devops";
import { BitbucketProvider } from "./bitbucket";
import { BitbucketDcProvider } from "./bitbucket-dc";
import { GiteaProvider } from "./gitea";
import { GitLabProvider } from "./gitlab";
import { GITHUB_API, GitHubProvider, type Fetch } from "./github/provider";
import type { Credential, ProviderId, RepoRef, SourceProvider } from "./types";

export interface ProviderMeta {
  id: ProviderId;
  label: string;
  /** Pre-filled base URL; null when the customer must supply one. */
  defaultBaseUrl: string | null;
  /** Whether the base URL can be changed (self-managed installs). */
  baseUrlEditable: boolean;
  baseUrlHint: string;
  tokenHelp: string;
  repoHint: string;
  webhookHelp: string;
  /** What the credential needs so Relaseal can create webhooks itself. */
  webhookPermission: string;
}

export const PROVIDERS: ProviderMeta[] = [
  {
    id: "gitlab",
    label: "GitLab",
    defaultBaseUrl: "https://gitlab.com",
    baseUrlEditable: true,
    baseUrlHint: "https://gitlab.com or your self-managed URL, e.g. https://gitlab.acme.com",
    tokenHelp: "Personal, group or project access token with the read_api scope (Reporter role is enough). Use the api scope and Maintainer role if Relaseal should create webhooks for you.",
    repoHint: "group/subgroup/project or its URL",
    webhookHelp: "Project or group → Settings → Webhooks. Paste the URL, put the secret in “Secret token”, and enable Tag push, Releases and Pipeline events.",
    webhookPermission: "it needs the api scope and the Maintainer role on the project",
  },
  {
    id: "bitbucket",
    label: "Bitbucket Cloud",
    defaultBaseUrl: "https://bitbucket.org",
    baseUrlEditable: false,
    baseUrlHint: "https://bitbucket.org",
    tokenHelp: "Workspace, project or repository access token with Repositories: Read and Pipelines: Read (add Webhooks: Read and write so Relaseal creates webhooks for you). An Atlassian API token can also be entered as email:token.",
    repoHint: "workspace/repository or its URL",
    webhookHelp: "Repository or workspace → Settings → Webhooks. Paste the URL and the secret, and enable Repository push and Build status updated.",
    webhookPermission: "it needs Webhooks: Read and write and admin rights on the repository",
  },
  {
    id: "bitbucket_dc",
    label: "Bitbucket Data Center",
    defaultBaseUrl: null,
    baseUrlEditable: true,
    baseUrlHint: "Your server URL, e.g. https://bitbucket.acme.com",
    tokenHelp: "HTTP access token (project or repository) with Repository read, or Repository admin so Relaseal creates webhooks for you. A personal token can also be entered as username:token.",
    repoHint: "PROJECT/repository or its URL",
    webhookHelp: "Repository → Settings → Webhooks. Paste the URL and the secret, and enable Repository: Push (tags).",
    webhookPermission: "it needs Repository admin permission",
  },
  {
    id: "azure_devops",
    label: "Azure DevOps",
    defaultBaseUrl: null,
    baseUrlEditable: true,
    baseUrlHint: "https://dev.azure.com/your-organization, or https://server/your-collection for Azure DevOps Server",
    tokenHelp: "Personal access token with Code (Read) and Build (Read); add Service hooks (Read & write) so Relaseal creates webhooks for you.",
    repoHint: "project/repository or its URL",
    webhookHelp: "Project settings → Service hooks → Web Hooks. Use Code pushed and Build completed, paste the URL, and add the HTTP header X-Relaseal-Token: <secret>.",
    webhookPermission: "it needs Service hooks (Read & write) and project administrator rights",
  },
  {
    id: "gitea",
    label: "Gitea / Forgejo",
    defaultBaseUrl: "https://codeberg.org",
    baseUrlEditable: true,
    baseUrlHint: "https://codeberg.org or your Gitea/Forgejo URL",
    tokenHelp: "Access token with read:repository and read:user (write:repository so Relaseal creates webhooks for you).",
    repoHint: "owner/repository or its URL",
    webhookHelp: "Repository → Settings → Webhooks → Gitea/Forgejo. Paste the URL and the secret, and enable Create, Release and Status events.",
    webhookPermission: "it needs write:repository and admin rights on the repository",
  },
  {
    id: "github",
    label: "GitHub Enterprise Server",
    defaultBaseUrl: null,
    baseUrlEditable: true,
    baseUrlHint: "Your server URL, e.g. https://github.acme.com (for github.com, use the GitHub App)",
    tokenHelp: "Fine-grained or classic token with read access to contents, metadata, actions and checks (plus Webhooks: write / admin:repo_hook so Relaseal creates webhooks for you).",
    repoHint: "owner/repository or its URL",
    webhookHelp: "Repository → Settings → Webhooks. Content type application/json, paste the URL and the secret, and select Releases, Branch or tag creation and Workflow runs.",
    webhookPermission: "it needs Webhooks: write (fine-grained) or admin:repo_hook (classic)",
  },
];

export function providerMeta(id: string): ProviderMeta | null {
  return PROVIDERS.find((p) => p.id === id) ?? null;
}

const SEG = /^[A-Za-z0-9._~ -]{1,200}$/;
const clean = (s: string) => decodeURIComponent(s).trim();

/**
 * Parses "owner/name" or a web URL on the connection's host into repository
 * coordinates. Returns null for anything else (including URLs on other hosts).
 */
export function parseRepoRef(provider: ProviderId, input: string, baseUrl: string): RepoRef | null {
  const t = input.trim().replace(/\.git$/, "").replace(/\/+$/, "");
  if (!t || t.length > 500) return null;
  let segs: string[];
  if (/^https?:\/\//i.test(t)) {
    let u: URL, base: URL;
    try {
      u = new URL(t);
      base = new URL(baseUrl);
    } catch {
      return null;
    }
    if (u.hostname.toLowerCase() !== base.hostname.toLowerCase()) return null;
    let path = u.pathname;
    const prefix = base.pathname.replace(/\/+$/, "");
    if (prefix && provider !== "azure_devops") {
      if (!path.startsWith(prefix + "/")) return null;
      path = path.slice(prefix.length);
    }
    segs = path.split("/").filter(Boolean);
    try {
      segs = segs.map(clean);
    } catch {
      return null;
    }
  } else {
    if (/^git@|:\/\//.test(t)) return null;
    segs = t.split("/").filter(Boolean).map((s) => s.trim());
  }
  let ref: RepoRef | null = null;
  switch (provider) {
    case "gitlab": {
      const dash = segs.indexOf("-");
      if (dash > 0) segs = segs.slice(0, dash);
      if (segs.length >= 2) ref = { owner: segs.slice(0, -1).join("/"), name: segs[segs.length - 1] };
      break;
    }
    case "bitbucket_dc": {
      if (segs[0] === "scm" && segs.length >= 3) ref = { owner: segs[1].toUpperCase(), name: segs[2] };
      else if ((segs[0] === "projects" || segs[0] === "users") && segs[2] === "repos" && segs[3])
        ref = { owner: segs[0] === "users" ? `~${segs[1]}` : segs[1], name: segs[3] };
      else if (segs.length === 2) ref = { owner: segs[0], name: segs[1] };
      break;
    }
    case "azure_devops": {
      const git = segs.indexOf("_git");
      if (git > 0 && segs[git + 1]) ref = { owner: segs[git - 1], name: segs[git + 1] };
      else if (segs.length === 2) ref = { owner: segs[0], name: segs[1] };
      break;
    }
    default:
      if (segs.length >= 2) ref = { owner: segs[0], name: segs[1] };
  }
  if (!ref) return null;
  const parts = [...ref.owner.split("/"), ref.name];
  return parts.every((p) => SEG.test(p) && p !== "." && p !== "..") ? ref : null;
}

/** API base for GitHub token connections (github.com or Enterprise Server). */
export function githubApiBase(baseUrl: string) {
  const u = new URL(baseUrl);
  return u.hostname === "github.com" ? GITHUB_API : `${u.origin}${u.pathname.replace(/\/+$/, "")}/api/v3`;
}

/** Builds a client for a token or OAuth connection. */
export function createProvider(provider: ProviderId, baseUrl: string, cred: Credential, fetchImpl: Fetch): SourceProvider {
  switch (provider) {
    case "gitlab":
      return new GitLabProvider(baseUrl, cred, fetchImpl);
    case "bitbucket":
      return new BitbucketProvider(cred, fetchImpl);
    case "bitbucket_dc":
      return new BitbucketDcProvider(baseUrl, cred, fetchImpl);
    case "azure_devops":
      return new AzureDevOpsProvider(baseUrl, cred, fetchImpl);
    case "gitea":
      return new GiteaProvider(baseUrl, cred, fetchImpl);
    case "github":
      return new GitHubProvider(async () => (cred === null ? null : typeof cred === "string" ? cred : cred.bearer()), fetchImpl, githubApiBase(baseUrl));
  }
}
