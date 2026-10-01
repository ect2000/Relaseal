"use server";
import { createHash } from "node:crypto";
import { unstable_rethrow } from "next/navigation";
import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { aiAnalyses } from "@/server/db/schema";
import { answer } from "@/server/assistant/query";
import { aiProvider, buildPrompt, SYSTEM_PROMPT, validCitations } from "@/server/assistant/ai";
import { audit } from "@/server/services/core";
import { withinRateLimit } from "@/server/auth/session";
import { log } from "@/server/log";
import { can } from "@/server/domain/roles";

export type AiState = { ok: boolean; message?: string; answer?: string; citations?: string[]; model?: string } | null;

export async function draftAnswerAction(slug: string, question: string, _: AiState, _d: FormData): Promise<AiState> {
  try {
    const ctx = await requireOrg(slug);
    // Sending evidence to an external model is limited to roles that can write product data.
    if (!can(ctx.role, "product.write")) return { ok: false, message: "Your role cannot send evidence to the AI provider." };
    const provider = aiProvider();
    if (!provider) return { ok: false, message: "AI is not enabled on this deployment." };
    if (!(await withinRateLimit(`ai:${ctx.org.id}`, 60, 3600))) return { ok: false, message: "AI request limit reached for this hour." };
    const q = question.slice(0, 500);
    const result = await withOrg(ctx.org.id, (tx) => answer(tx, slug, q));
    if (!result.records.length) return { ok: false, message: "No records to ground an answer on." };
    const out = await provider.answer(q, result);
    const citations = validCitations(out.citations, result);
    const promptDigest = createHash("sha256").update(SYSTEM_PROMPT + buildPrompt(q, result)).digest("hex");
    await withOrg(ctx.org.id, async (tx) => {
      const [row] = await tx
        .insert(aiAnalyses)
        .values({
          organizationId: ctx.org.id,
          purpose: "assistant.answer",
          provider: out.provider,
          model: out.model,
          promptDigest,
          inputRefs: result.records.map((r) => ({ ref: r.ref, type: r.type, href: r.href })),
          output: out.answer,
          citations: citations.map((c) => ({ type: "record", id: c, label: result.records.find((r) => r.ref === c)!.label })),
          createdBy: ctx.user.id,
        })
        .returning({ id: aiAnalyses.id });
      await audit(tx, { orgId: ctx.org.id, userId: ctx.user.id, role: ctx.role, kind: "user" }, "ai.answer_drafted", "ai_analysis", row.id, { intent: result.intent, model: out.model, records: result.records.length });
    });
    return { ok: true, answer: out.answer, citations, model: out.model };
  } catch (e) {
    unstable_rethrow(e);
    log.error("ai.answer_failed", { error: e });
    return { ok: false, message: "The AI provider could not answer. The evidence records below remain authoritative." };
  }
}
