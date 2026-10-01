import { requireOrg } from "@/server/auth/guard";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { createProductAction } from "../../actions";
import { TYPE_LABEL } from "@/components/app/labels";

export const metadata = { title: "New product" };

export default async function NewProduct({ params }: { params: Promise<{ org: string }> }) {
  const { org: slug } = await params;
  await requireOrg(slug);
  return (
    <div className="rs-stack" style={{ maxWidth: 620 }}>
      <h1 className="rs-h1">Add product</h1>
      <p className="rs-sub">Name it as it appears on the market. You can connect repositories next.</p>
      <ActionForm action={createProductAction.bind(null, slug)} className="rs-form rs-card pad">
        <label className="rs-field"><span>Product name</span><input className="rs-input" name="name" required maxLength={120} placeholder="Northstar Agent" /></label>
        <label className="rs-field">
          <span>Product type</span>
          <select className="rs-select" name="productType" defaultValue="software">
            {Object.entries(TYPE_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <small>Descriptive only. Relaseal does not infer regulatory classification from it.</small>
        </label>
        <label className="rs-field"><span>Description (optional)</span><textarea className="rs-textarea" name="description" maxLength={2000} /></label>
        <div className="rs-row"><SubmitButton pendingLabel="Creating…">Create product</SubmitButton></div>
      </ActionForm>
    </div>
  );
}
