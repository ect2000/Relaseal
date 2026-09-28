import { NextResponse } from "next/server";
import { leadSchema } from "@/lib/lead-validation";
import { leadRepository } from "@/lib/leads";
import { allowSubmission } from "@/lib/rate-limit";
export const runtime = "nodejs";
export async function POST(req: Request) {
  const origin = req.headers.get("origin");
  if (!origin || origin !== new URL(req.url).origin)
    return NextResponse.json(
      { error: "Invalid request origin." },
      { status: 403 },
    );
  if (!req.headers.get("content-type")?.startsWith("application/json"))
    return NextResponse.json({ error: "JSON required." }, { status: 415 });
  if (Number(req.headers.get("content-length") || 0) > 16384)
    return NextResponse.json({ error: "Request too large." }, { status: 413 });
  try {
    const reader = req.body?.getReader();
    if (!reader)
      return NextResponse.json({ error: "Empty request." }, { status: 400 });
    let bytes = 0;
    const chunks: Uint8Array[] = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > 16384) {
        await reader.cancel();
        return NextResponse.json(
          { error: "Request too large." },
          { status: 413 },
        );
      }
      chunks.push(value);
    }
    let json: unknown;
    try {
      json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      return NextResponse.json({ error: "Invalid JSON." }, { status: 400 });
    }
    const parsed = leadSchema.safeParse(json);
    if (!parsed.success)
      return NextResponse.json(
        {
          error:
            parsed.error.issues[0]?.message || "Please check your details.",
        },
        { status: 400 },
      );
    const repo = leadRepository();
    if (!repo)
      return NextResponse.json(
        {
          error:
            "Pilot registration is not connected yet. Please check back soon; your details have not been stored.",
        },
        { status: 503 },
      );
    const ip = process.env.VERCEL
      ? req.headers.get("x-vercel-forwarded-for") || "unknown"
      : "local-development";
    if (!(await allowSubmission(ip)))
      return NextResponse.json(
        { error: "Too many requests. Please try again in an hour." },
        { status: 429, headers: { "Retry-After": "3600" } },
      );
    const { website, privacy_acknowledged, ...data } = parsed.data;
    void website;
    void privacy_acknowledged;
    await repo.save({
      ...data,
      privacy_acknowledged_at: new Date().toISOString(),
    });
    return NextResponse.json(
      { ok: true },
      { status: 201, headers: { "Cache-Control": "no-store" } },
    );
  } catch {
    return NextResponse.json(
      { error: "We could not save your request. Please try again later." },
      { status: 503 },
    );
  }
}
