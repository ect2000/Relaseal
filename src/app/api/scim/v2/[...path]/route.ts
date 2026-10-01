import { NextResponse, type NextRequest } from "next/server";
import { productConfigured } from "@/server/env";
import { authenticateScim, createUser, deleteUser, getUser, listUsers, patchUser, replaceUser, ScimError, SERVICE_PROVIDER_CONFIG } from "@/server/services/scim";
import { withinRateLimit } from "@/server/auth/session";
import { log } from "@/server/log";

type Ctx = { params: Promise<{ path: string[] }> };
const TYPE = "application/scim+json";

const json = (body: unknown, status = 200) => new NextResponse(body === null ? null : JSON.stringify(body), { status, headers: { "content-type": TYPE, "cache-control": "no-store" } });
const error = (status: number, detail: string, scimType?: string) =>
  json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: String(status), detail, ...(scimType ? { scimType } : {}) }, status);

async function handle(req: NextRequest, ctx: Ctx, method: string) {
  if (!productConfigured()) return error(503, "Not configured.");
  const orgId = await authenticateScim(req.headers.get("authorization"));
  if (!orgId) return error(401, "Invalid or revoked SCIM token.");
  if (!(await withinRateLimit(`scim:${orgId}`, 2000, 3600))) return error(429, "Too many requests.");
  const { path } = await ctx.params;
  const [resource, id, ...rest] = path;
  if (rest.length) return error(404, "Not found.");
  try {
    const body = ["POST", "PUT", "PATCH"].includes(method) ? ((await req.json().catch(() => null)) as Record<string, unknown> | null) : null;
    if (["POST", "PUT", "PATCH"].includes(method) && !body) return error(400, "Body must be JSON.", "invalidSyntax");
    if (resource === "ServiceProviderConfig" && method === "GET") return json(SERVICE_PROVIDER_CONFIG);
    if (resource === "ResourceTypes" && method === "GET")
      return json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], totalResults: 1, Resources: [{ schemas: ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], id: "User", name: "User", endpoint: "/Users", schema: "urn:ietf:params:scim:schemas:core:2.0:User" }] });
    if (resource === "Schemas" && method === "GET")
      return json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], totalResults: 1, Resources: [{ id: "urn:ietf:params:scim:schemas:core:2.0:User", name: "User", attributes: [] }] });
    if (resource === "Groups" && method === "GET") return json({ schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], totalResults: 0, startIndex: 1, itemsPerPage: 0, Resources: [] });
    if (resource !== "Users") return error(404, "Only Users are supported.");
    const q = req.nextUrl.searchParams;
    if (!id && method === "GET") return json(await listUsers(orgId, q.get("filter"), Number(q.get("startIndex") ?? 1), Number(q.get("count") ?? 100)));
    if (!id && method === "POST") return json(await createUser(orgId, body!), 201);
    if (id && method === "GET") return json(await getUser(orgId, id));
    if (id && method === "PUT") return json(await replaceUser(orgId, id, body!));
    if (id && method === "PATCH") return json(await patchUser(orgId, id, body!));
    if (id && method === "DELETE") {
      await deleteUser(orgId, id);
      return json(null, 204);
    }
    return error(405, "Method not allowed.");
  } catch (e) {
    if (e instanceof ScimError) return error(e.status, e.message, e.scimType);
    log.error("scim.failed", { error: e });
    return error(500, "Internal error.");
  }
}

export const GET = (req: NextRequest, ctx: Ctx) => handle(req, ctx, "GET");
export const POST = (req: NextRequest, ctx: Ctx) => handle(req, ctx, "POST");
export const PUT = (req: NextRequest, ctx: Ctx) => handle(req, ctx, "PUT");
export const PATCH = (req: NextRequest, ctx: Ctx) => handle(req, ctx, "PATCH");
export const DELETE = (req: NextRequest, ctx: Ctx) => handle(req, ctx, "DELETE");
