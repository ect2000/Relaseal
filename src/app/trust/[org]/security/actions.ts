"use server";
import { clientIp, withinRateLimit } from "@/server/auth/session";
import { publicOrganization, submitVulnerabilityReport } from "@/server/services/disclosure";
import { ServiceError } from "@/server/services/core";
import { log } from "@/server/log";

export type ReportState = { ok: boolean; message: string; reference?: string } | null;

const field = (d: FormData, k: string, max: number) => {
  const v = d.get(k);
  return typeof v === "string" ? v.slice(0, max) : "";
};

/** Public vulnerability report (no account). Rate-limited per IP and per organization. */
export async function reportVulnerabilityAction(slug: string, lang: "es" | "en", _: ReportState, data: FormData): Promise<ReportState> {
  const es = lang === "es";
  // Honeypot: real users never see or fill this field.
  if (field(data, "website", 200)) return { ok: true, message: es ? "Gracias. Hemos recibido su informe." : "Thank you. We received your report." };
  const org = await publicOrganization(slug);
  if (!org || !org.policy.intakeEnabled) return { ok: false, message: es ? "Este canal no acepta informes." : "This channel does not accept reports." };
  const ip = await clientIp();
  if (!(await withinRateLimit(`cvd-report:${ip}`, 5, 3600)) || !(await withinRateLimit(`cvd-report-org:${org.id}`, 100, 86_400)))
    return { ok: false, message: es ? "Demasiados informes. Inténtelo más tarde o use el correo de contacto." : "Too many reports. Try again later or use the contact email." };
  try {
    const id = await submitVulnerabilityReport(
      org.id,
      {
        productId: /^[0-9a-f-]{36}$/i.test(field(data, "productId", 64)) ? field(data, "productId", 64) : null,
        productText: field(data, "productText", 200),
        reporterName: field(data, "name", 200),
        reporterEmail: field(data, "email", 320),
        title: field(data, "title", 200),
        description: field(data, "description", 20000),
        disclosureConsent: data.get("credit") === "on",
      },
      ip,
    );
    return {
      ok: true,
      reference: id.slice(0, 8).toUpperCase(),
      message: es
        ? `Gracias. Hemos recibido su informe (referencia ${id.slice(0, 8).toUpperCase()}). Le contestaremos en el plazo indicado en la política.`
        : `Thank you. We received your report (reference ${id.slice(0, 8).toUpperCase()}). We will reply within the time stated in the policy.`,
    };
  } catch (e) {
    if (e instanceof ServiceError) return { ok: false, message: e.message };
    log.error("cvd.report_failed", { error: e });
    return { ok: false, message: es ? "No se pudo enviar. Use el correo de contacto." : "Could not send. Please use the contact email." };
  }
}
