import { NextResponse, type NextRequest } from "next/server";
import { requireOrg } from "@/server/auth/route-guard";
import { can } from "@/server/domain/roles";
import { env, githubAppConfigured } from "@/server/env";
import { signState } from "@/server/services/github-app";

export async function GET(req: NextRequest) {
  const slug = req.nextUrl.searchParams.get("org") ?? "";
  const ctx = await requireOrg(slug);
  if (!ctx) return NextResponse.redirect(new URL("/login", req.url));
  if (!can(ctx.role, "org.manage")) return NextResponse.json({ error: "forbidden" }, { status: 403 });
  if (!githubAppConfigured()) return NextResponse.json({ error: "github_app_not_configured" }, { status: 503 });
  const state = signState({ org: ctx.org.id, user: ctx.user.id });
  const url = new URL(`https://github.com/apps/${env().GITHUB_APP_SLUG}/installations/new`);
  url.searchParams.set("state", state);
  return NextResponse.redirect(url);
}
