import { redirect } from "next/navigation";
import { Brand } from "@/components/ui";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { requireUser, userOrganizations } from "@/server/auth/guard";
import { acceptInvitationAction, createOrganizationAction } from "./actions";
import { pendingInvitationsFor } from "@/server/services/orgs";

export const metadata = { title: "Get started" };

export default async function Page({ searchParams }: { searchParams: Promise<{ new?: string }> }) {
  const user = await requireUser();
  const orgs = await userOrganizations(user.id);
  const { new: creating } = await searchParams;
  const invites = await pendingInvitationsFor(user.email);
  if (orgs.length && !creating && !invites.length) redirect(`/app/${orgs[0].slug}`);
  return (
    <main id="main" className="rs-auth">
      <div className="rs-auth-card">
        <Brand />
        {invites.length > 0 && (
          <section className="rs-card pad rs-stack" style={{ marginBottom: 24 }} aria-labelledby="inv">
            <h2 id="inv" className="rs-h2" style={{ margin: 0 }}>Invitations</h2>
            {invites.map((i) => (
              <ActionForm key={i.id} action={acceptInvitationAction.bind(null, i.id)} className="rs-row" >
                <span style={{ flex: 1 }}>{i.orgName} <span className="rs-chip">{i.role.toLowerCase()}</span></span>
                <SubmitButton className="rs-btn sm primary" pendingLabel="Joining…">Accept</SubmitButton>
              </ActionForm>
            ))}
            {orgs.length > 0 && <a className="rs-link rs-small" href={`/app/${orgs[0].slug}`}>Continue to {orgs[0].name}</a>}
          </section>
        )}
        <p className="rs-eyebrow">{orgs.length ? "New organization" : "Step 1 of 3"}</p>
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
