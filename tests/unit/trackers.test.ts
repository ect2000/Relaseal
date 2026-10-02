import { test } from "node:test";
import assert from "node:assert/strict";
import { JiraClient, LinearClient } from "../../src/server/providers/trackers";

test("Linear: team lookup, issue creation and state mapping", async () => {
  const calls: { query: string; variables: Record<string, unknown> }[] = [];
  const fetchImpl = (async (_u: string | URL | Request, init: RequestInit = {}) => {
    assert.equal(new Headers(init.headers).get("authorization"), "lin_api_x");
    const body = JSON.parse(String(init.body));
    calls.push(body);
    if (body.query.includes("teams")) return new Response(JSON.stringify({ data: { teams: { nodes: [{ id: "team-1" }] } } }));
    if (body.query.includes("viewer")) return new Response(JSON.stringify({ data: { viewer: { email: "a@acme.example", name: "A" } } }));
    if (body.query.includes("issueCreate")) return new Response(JSON.stringify({ data: { issueCreate: { success: true, issue: { id: "i1", identifier: "SEC-7", url: "https://linear.app/acme/issue/SEC-7", state: { name: "Backlog", type: "backlog" } } } } }));
    return new Response(JSON.stringify({ data: { issue: { id: "i1", identifier: "SEC-7", url: "u", state: { name: "In Progress", type: "started" } } } }));
  }) as typeof fetch;
  const c = new LinearClient("lin_api_x", "SEC", fetchImpl);
  assert.deepEqual(await c.verify(), { account: "a@acme.example" });
  const i = await c.createIssue({ title: "t", description: "d", labels: [] });
  assert.deepEqual([i.key, i.category], ["SEC-7", "todo"]);
  assert.equal(calls.find((x) => x.query.includes("issueCreate"))!.variables.input && (calls.find((x) => x.query.includes("issueCreate"))!.variables.input as { teamId: string }).teamId, "team-1");
  assert.equal((await c.getIssue("i1"))?.category, "in_progress");
});

test("Jira: Data Center tokens use Bearer, Cloud email:token uses Basic", async () => {
  const seen: string[] = [];
  const f = (async (_u: string | URL | Request, init: RequestInit = {}) => {
    seen.push(new Headers(init.headers).get("authorization") ?? "");
    return new Response(JSON.stringify({ id: "1", key: "SEC-1", fields: { status: { name: "In Review", statusCategory: { key: "indeterminate" } } } }));
  }) as typeof fetch;
  assert.equal((await new JiraClient("https://jira.acme.example", "pat-123", "SEC", f).getIssue("SEC-1"))?.category, "in_progress");
  await new JiraClient("https://acme.atlassian.net/", "me@acme.example:tok", "SEC", f).getIssue("SEC-1");
  assert.deepEqual(seen, ["Bearer pat-123", `Basic ${Buffer.from("me@acme.example:tok").toString("base64")}`]);
});
