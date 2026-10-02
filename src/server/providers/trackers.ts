// Issue trackers: Jira (Cloud and Data Center, REST v2) and Linear (GraphQL). Create an
// issue and read its status; statuses are normalized to todo / in_progress / done.
import { ProviderError } from "./types";
import { networkCall, type Fetch } from "./github/provider";

export type StatusCategory = "todo" | "in_progress" | "done";

export interface TrackerIssue {
  id: string;
  key: string;
  url: string;
  status: string | null;
  category: StatusCategory | null;
}

export interface TrackerClient {
  verify(): Promise<{ account: string | null }>;
  createIssue(input: { title: string; description: string; labels: string[] }): Promise<TrackerIssue>;
  getIssue(id: string): Promise<TrackerIssue | null>;
}

type J = Record<string, unknown>;

/** Jira. Credential "email:api_token" (Cloud, Basic) or a personal access token (Data Center, Bearer). Project "KEY" or "KEY/IssueType". */
export class JiraClient implements TrackerClient {
  private readonly base: string;
  private readonly project: string;
  private readonly issueType: string;
  constructor(baseUrl: string, private readonly credential: string, projectKey: string, private readonly fetchImpl: Fetch) {
    this.base = baseUrl.replace(/\/+$/, "");
    const [p, t] = projectKey.split("/");
    this.project = (p ?? "").trim();
    this.issueType = (t ?? "Task").trim() || "Task";
  }

  private auth() {
    return this.credential.includes(":") ? `Basic ${Buffer.from(this.credential).toString("base64")}` : `Bearer ${this.credential}`;
  }

  private async call(path: string, init: RequestInit = {}): Promise<J | null> {
    const res = await networkCall("Jira", () =>
      this.fetchImpl(`${this.base}/rest/api/2${path}`, {
        ...init,
        headers: { Accept: "application/json", "Content-Type": "application/json", Authorization: this.auth(), "User-Agent": "Relaseal" },
        signal: AbortSignal.timeout(20000),
        redirect: "manual",
      }),
    );
    if (res.status === 404) return null;
    if (res.status === 401 || res.status === 403) throw new ProviderError("Jira rejected the credentials or the project permissions.", res.status);
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { errorMessages?: string[]; errors?: Record<string, string> };
      const detail = [...(body.errorMessages ?? []), ...Object.values(body.errors ?? {})].join("; ").slice(0, 300);
      throw new ProviderError(`Jira error ${res.status}${detail ? `: ${detail}` : ""}`, res.status, res.status >= 500);
    }
    return res.status === 204 ? {} : ((await res.json()) as J);
  }

  async verify() {
    const me = await this.call("/myself");
    if (!me) throw new ProviderError("Jira API not found at this URL.", 404);
    const project = await this.call(`/project/${encodeURIComponent(this.project)}`);
    if (!project) throw new ProviderError(`Jira project ${this.project} not found or not visible.`, 404);
    return { account: String(me.emailAddress ?? me.displayName ?? me.name ?? "") || null };
  }

  private toIssue(i: J): TrackerIssue {
    const status = ((i.fields as J)?.status ?? {}) as J;
    const cat = String(((status.statusCategory ?? {}) as J).key ?? "");
    return {
      id: String(i.id),
      key: String(i.key),
      url: `${this.base}/browse/${i.key}`,
      status: typeof status.name === "string" ? status.name : null,
      category: cat === "done" ? "done" : cat === "indeterminate" ? "in_progress" : cat === "new" ? "todo" : null,
    };
  }

  async createIssue(input: { title: string; description: string; labels: string[] }) {
    const created = await this.call("/issue", {
      method: "POST",
      body: JSON.stringify({ fields: { project: { key: this.project }, issuetype: { name: this.issueType }, summary: input.title.slice(0, 250), description: input.description.slice(0, 30000), labels: input.labels } }),
    });
    if (!created) throw new ProviderError("Jira project not found.", 404);
    return (await this.getIssue(String(created.key))) ?? { id: String(created.id), key: String(created.key), url: `${this.base}/browse/${created.key}`, status: null, category: "todo" };
  }

  async getIssue(id: string) {
    const i = await this.call(`/issue/${encodeURIComponent(id)}?fields=status`);
    return i ? this.toIssue(i) : null;
  }
}

/** Linear. Credential: personal API key. Project: team key (e.g. "SEC"). */
export class LinearClient implements TrackerClient {
  private teamId: string | null = null;
  constructor(private readonly apiKey: string, private readonly teamKey: string, private readonly fetchImpl: Fetch) {}

  private async gql<T>(query: string, variables: J = {}): Promise<T> {
    const res = await networkCall("Linear", () =>
      this.fetchImpl("https://api.linear.app/graphql", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: this.apiKey, "User-Agent": "Relaseal" },
        body: JSON.stringify({ query, variables }),
        signal: AbortSignal.timeout(20000),
      }),
    );
    if (res.status === 401 || res.status === 403) throw new ProviderError("Linear rejected the API key.", res.status);
    const body = (await res.json().catch(() => ({}))) as { data?: T; errors?: { message: string }[] };
    if (!res.ok || body.errors?.length) throw new ProviderError(`Linear error: ${body.errors?.[0]?.message ?? res.status}`, res.status, res.status >= 500);
    return body.data as T;
  }

  private async team() {
    if (this.teamId) return this.teamId;
    const d = await this.gql<{ teams: { nodes: { id: string }[] } }>("query($key: String!) { teams(filter: { key: { eq: $key } }) { nodes { id } } }", { key: this.teamKey });
    const id = d.teams.nodes[0]?.id;
    if (!id) throw new ProviderError(`Linear team ${this.teamKey} not found.`, 404);
    this.teamId = id;
    return id;
  }

  private toIssue(i: { id: string; identifier: string; url: string; state?: { name: string; type: string } | null }): TrackerIssue {
    const t = i.state?.type ?? "";
    return { id: i.id, key: i.identifier, url: i.url, status: i.state?.name ?? null, category: t === "completed" || t === "canceled" ? "done" : t === "started" ? "in_progress" : t ? "todo" : null };
  }

  async verify() {
    const d = await this.gql<{ viewer: { email: string | null; name: string } }>("query { viewer { email name } }");
    await this.team();
    return { account: d.viewer.email ?? d.viewer.name };
  }

  async createIssue(input: { title: string; description: string; labels: string[] }) {
    const teamId = await this.team();
    const d = await this.gql<{ issueCreate: { success: boolean; issue: { id: string; identifier: string; url: string; state: { name: string; type: string } } } }>(
      "mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url state { name type } } } }",
      { input: { teamId, title: input.title.slice(0, 250), description: input.description.slice(0, 30000) } },
    );
    if (!d.issueCreate.success) throw new ProviderError("Linear did not create the issue.");
    return this.toIssue(d.issueCreate.issue);
  }

  async getIssue(id: string) {
    const d = await this.gql<{ issue: { id: string; identifier: string; url: string; state: { name: string; type: string } } | null }>(
      "query($id: String!) { issue(id: $id) { id identifier url state { name type } } }",
      { id },
    );
    return d.issue ? this.toIssue(d.issue) : null;
  }
}
