import { redirect } from "next/navigation";
import { Brand } from "@/components/ui";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { requireUser, userOrganizations } from "@/server/auth/guard";
import { createOrganizationAction } from "./actions";

export const metadata = { title: "Get started" };

export default async function Page({ searchParams }: { searchParams: Promise<{ new?: string }> }) {
  const user = await requireUser();
  const orgs = await userOrganizations(user.id);
  const { new: creating } = await searchParams;
  if (orgs.length && !creating) redirect(`/app/${orgs[0].slug}`);
  return (
    <main id="main" className="rs-auth">
      <div className="rs-auth-card">
        <Brand />
        <p className="rs-eyebrow">Step 1 of 3</p>
        <h1 className="rs-h1">Name your organization</h1>
        <p className="rs-sub" style={{ marginBottom: 20 }}>
          The manufacturer that ships the products. Next you add a product and connect its repository.
        </p>
        <ActionForm action={createOrganizationAction}>
          <label className="rs-field">
            <span>Organization name</span>
            <input className="rs-input" name="name" required minLength={2} maxLength={120} placeholder="Northstar Devices GmbH" />
          </label>
          <SubmitButton pendingLabel="Creating…">Create organization</SubmitButton>
        </ActionForm>
      </div>
    </main>
  );
}
