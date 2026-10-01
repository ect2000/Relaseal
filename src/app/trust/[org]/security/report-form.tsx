"use client";
import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import type { ReportState } from "./actions";

function Send({ label, pending }: { label: string; pending: string }) {
  const { pending: busy } = useFormStatus();
  return <button className="rs-btn primary" type="submit" disabled={busy}>{busy ? pending : label}</button>;
}

const T = {
  es: { product: "Producto", other: "Otro / no lo sé", productText: "Producto y versión (si no está en la lista)", title: "Título", description: "Descripción, impacto y pasos para reproducir", name: "Nombre (opcional)", email: "Correo electrónico para responderle", credit: "Quiero que se me reconozca en el aviso de seguridad", send: "Enviar informe", sending: "Enviando…", note: "No incluya datos personales de terceros. Si dispone de una clave pública, puede cifrar los detalles y enviarlos por correo." },
  en: { product: "Product", other: "Other / not sure", productText: "Product and version (if not in the list)", title: "Title", description: "Description, impact and steps to reproduce", name: "Name (optional)", email: "Email so we can reply", credit: "I would like to be credited in the security advisory", send: "Send report", sending: "Sending…", note: "Do not include third parties' personal data. If a public key is offered, you can encrypt the details and send them by email." },
};

export function ReportForm({ action, products, lang }: { action: (s: ReportState, d: FormData) => Promise<ReportState>; products: { id: string; name: string }[]; lang: "es" | "en" }) {
  const [state, submit] = useActionState(action, null);
  const t = T[lang];
  if (state?.ok) return <p className="rs-alert ok" role="status">{state.message}</p>;
  return (
    <form action={submit} className="rs-form">
      <label className="rs-field">
        <span>{t.product}</span>
        <select className="rs-select" name="productId" defaultValue="">
          <option value="">{t.other}</option>
          {products.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </label>
      <label className="rs-field"><span>{t.productText}</span><input className="rs-input" name="productText" maxLength={200} /></label>
      <label className="rs-field"><span>{t.title}</span><input className="rs-input" name="title" required minLength={3} maxLength={200} /></label>
      <label className="rs-field"><span>{t.description}</span><textarea className="rs-textarea" name="description" required minLength={10} maxLength={20000} style={{ minHeight: 160 }} /></label>
      <div className="rs-grid cols-2">
        <label className="rs-field"><span>{t.name}</span><input className="rs-input" name="name" maxLength={200} autoComplete="name" /></label>
        <label className="rs-field"><span>{t.email}</span><input className="rs-input" type="email" name="email" required maxLength={320} autoComplete="email" /></label>
      </div>
      <label className="rs-row rs-small" style={{ gap: 6 }}><input type="checkbox" name="credit" /> {t.credit}</label>
      {/* Honeypot for bots: hidden from people and assistive technology. */}
      <input type="text" name="website" tabIndex={-1} autoComplete="off" aria-hidden="true" style={{ position: "absolute", left: "-10000px", width: 1, height: 1 }} />
      <p className="rs-small rs-muted" style={{ margin: 0 }}>{t.note}</p>
      <div aria-live="polite">{state && !state.ok && <p className="rs-alert error">{state.message}</p>}</div>
      <div className="rs-row"><Send label={t.send} pending={t.sending} /></div>
    </form>
  );
}
