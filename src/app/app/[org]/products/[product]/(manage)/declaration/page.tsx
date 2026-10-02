import { requireOrg } from "@/server/auth/guard";
import { withOrg } from "@/server/db/client";
import { can } from "@/server/domain/roles";
import { declarationView } from "@/server/services/declarations";
import { listMembers } from "@/server/services/orgs";
import { DECLARATION_FIELDS, PROCEDURES, missingDeclarationFields } from "@/server/compliance/declaration";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { ApprovalPanel } from "@/components/app/approval-panel";
import { productOr404 } from "../../../../../_lib/product";
import { decideAction } from "../../../../compliance-actions";
import { declarationAction } from "../../../../cra-actions";
import { getT } from "@/server/i18n";

export const metadata = { title: "EU declaration of conformity" };

const CLASS_LABEL: Record<string, string> = {
  default: "default category",
  I: "important product, class I",
  II: "important product, class II",
  critical: "critical product",
};

export default async function Declaration({ params }: { params: Promise<{ org: string; product: string }> }) {
  const t = await getT();
  const { org: slug, product: productSlug } = await params;
  const ctx = await requireOrg(slug);
  const product = await productOr404(ctx, productSlug);
  const v = await withOrg(ctx.org.id, (tx) => declarationView(tx, product.id));
  const members = new Map((await listMembers(ctx.org.id)).map((m) => [m.userId, m.name]));
  const manage = can(ctx.role, "framework.manage");
  const values = (v.current?.content as Record<string, string> | undefined) ?? v.prefill;
  const missing = missingDeclarationFields(values);
  const base = `/app/${slug}/products/${product.slug}/declaration`;
  return (
    <div className="rs-grid side">
      <div className="rs-stack">
        <p className="rs-sub" style={{ margin: 0 }}>
          Annex V of Regulation (EU) 2024/2847. For the Spanish market the declaration must be available in Spanish; Relaseal renders the same content
          in Spanish and English. The declaration and CE marking apply from 11 December 2027. Have it reviewed by your legal team before signing.
        </p>
        <p className="rs-small rs-muted" style={{ margin: 0 }}>
          Suggested procedure from the latest scope assessment ({v.scopeAt ? <When date={v.scopeAt} /> : "none yet"}): {CLASS_LABEL[v.classification]}. Classification decides the
          procedure (Art 32); confirm it before signing.
        </p>
        <ActionForm action={declarationAction.bind(null, slug, product.id)}>
          <section className="rs-card">
            <header><h2>{t("Declaration content")}</h2><span className="rs-small rs-muted">{v.current ? `revision ${v.current.revision}` : "prefilled from the product"}</span></header>
            <div className="rs-body rs-stack" style={{ gap: 10 }}>
              {DECLARATION_FIELDS.map((f) =>
                f.key === "procedure" ? (
                  <label key={f.key} className="rs-field">
                    <span>{f.label}</span>
                    <select className="rs-select" name="procedure" defaultValue={values.procedure ?? "module_a"} disabled={!manage}>
                      {Object.entries(PROCEDURES).map(([k, p]) => <option key={k} value={k}>{p.en}</option>)}
                    </select>
                  </label>
                ) : (
                  <label key={f.key} className="rs-field">
                    <span>{f.label}{f.required ? "" : " (optional)"}</span>
                    {["product_identification", "standards", "additional_info", "manufacturer_address", "authorised_representative", "other_legislation"].includes(f.key) ? (
                      <textarea className="rs-textarea" name={f.key} defaultValue={values[f.key] ?? ""} disabled={!manage} style={{ minHeight: 56 }} />
                    ) : (
                      <input className="rs-input" name={f.key} type={f.key === "date" ? "date" : f.key === "declaration_url" ? "url" : "text"} defaultValue={values[f.key] ?? ""} disabled={!manage} />
                    )}
                  </label>
                ),
              )}
              {manage && <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Saving…")}>{t("Save revision")}</SubmitButton></div>}
            </div>
          </section>
        </ActionForm>
      </div>
      <div className="rs-stack">
        <section className="rs-card pad rs-stack" style={{ gap: 8 }}>
          <h2 className="rs-h2" style={{ margin: 0 }}>{t("Documents")}</h2>
          {missing.length > 0 && <p className="rs-alert warn" style={{ margin: 0 }}>Still missing: {missing.join(", ")}.</p>}
          {v.current ? (
            <div className="rs-row">
              <a className="rs-btn" href={`${base}/print?lang=es`}>Declaración (ES)</a>
              <a className="rs-btn" href={`${base}/print?lang=en`}>Declaration (EN)</a>
            </div>
          ) : (
            <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Save a revision to produce the printable declaration.")}</p>
          )}
          <p className="rs-small rs-muted" style={{ margin: 0 }}>{t("Print to PDF and sign. The simplified declaration (Annex VI) is included for the product documentation.")}</p>
        </section>
        {v.current && (
          <ApprovalPanel
            title={t("Approval before signing")}
            digest={v.current.digest}
            approvals={v.approvals}
            members={members}
            canApprove={can(ctx.role, "framework.approve")}
            action={decideAction.bind(null, slug, "conformity_declaration", v.current.id)}
          />
        )}
        {v.revisions.length > 1 && (
          <section className="rs-card pad">
            <h2 className="rs-h2">{t("History")}</h2>
            <ul className="rs-small" style={{ margin: 0, paddingLeft: 18 }}>
              {v.revisions.map((r) => (
                <li key={r.id}>Revision {r.revision} · <When date={r.createdAt} /> · {members.get(r.actorUserId) ?? "former member"}</li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}
