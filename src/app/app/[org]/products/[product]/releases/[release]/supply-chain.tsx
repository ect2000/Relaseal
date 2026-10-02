import { desc, eq } from "drizzle-orm";
import { withOrg } from "@/server/db/client";
import { artifactAttestations } from "@/server/db/schema";
import { ActionForm, SubmitButton } from "@/components/app/forms";
import { When } from "@/components/app/bits";
import { registerImageAction, uploadBundleAction } from "../../../../actions";
import { getT } from "@/server/i18n";

/** Signatures and provenance verified by Relaseal for one release. */
export async function SupplyChain({ orgId, slug, releaseId, write }: { orgId: string; slug: string; releaseId: string; write: boolean }) {
  const t = await getT();
  const rows = await withOrg(orgId, (tx) =>
    tx
      .select({
        id: artifactAttestations.id,
        kind: artifactAttestations.kind,
        predicateType: artifactAttestations.predicateType,
        verified: artifactAttestations.verified,
        verificationError: artifactAttestations.verificationError,
        signerIdentity: artifactAttestations.signerIdentity,
        signerIssuer: artifactAttestations.signerIssuer,
        builderId: artifactAttestations.builderId,
        sourceRepository: artifactAttestations.sourceRepository,
        sourceCommit: artifactAttestations.sourceCommit,
        commitMatches: artifactAttestations.commitMatches,
        subjectMatches: artifactAttestations.subjectMatches,
        origin: artifactAttestations.origin,
        createdAt: artifactAttestations.createdAt,
        subjects: artifactAttestations.subjects,
      })
      .from(artifactAttestations)
      .where(eq(artifactAttestations.releaseId, releaseId))
      .orderBy(desc(artifactAttestations.createdAt)),
  );
  return (
    <section className="rs-card" aria-labelledby="sc">
      <header><h2 id="sc">{t("Signatures &amp; provenance")}</h2><span className="rs-small rs-muted">verified by Relaseal against the Sigstore trust root</span></header>
      {rows.length === 0 ? (
        <div className="rs-empty">
          None yet. GitHub artifact attestations are collected automatically; images signed with cosign (new bundle format) are verified when you add
          the image; CI templates upload bundles.
        </div>
      ) : (
        <table className="rs-table stack">
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td data-label={t("Type")}>
                  <span className={`rs-chip ${r.verified ? "ok" : "bad"}`}>{r.verified ? "verified" : "not verified"}</span>{" "}
                  <strong className="rs-small">{r.kind === "provenance" ? "SLSA provenance" : r.kind === "signature" ? "Signature" : "Attestation"}</strong>
                  <div className="rs-small rs-muted rs-break">{r.predicateType ?? "message signature"} · {r.subjects.length} subject(s) · via {r.origin}</div>
                </td>
                <td data-label={t("Signer")} className="rs-small rs-break">
                  {r.signerIdentity ?? (r.verificationError ? <span className="st-attention">{r.verificationError}</span> : "—")}
                  {r.signerIssuer && <div className="rs-muted">{r.signerIssuer}</div>}
                </td>
                <td data-label={t("Source")} className="rs-small rs-break">
                  {r.sourceCommit ? (
                    <>
                      <span className="rs-mono">{r.sourceCommit.slice(0, 12)}</span>{" "}
                      {r.commitMatches === true && <span className="rs-chip ok">release commit</span>}
                      {r.commitMatches === false && <span className="rs-chip bad">different commit</span>}
                      {r.sourceRepository && <div className="rs-muted">{r.sourceRepository}</div>}
                    </>
                  ) : (
                    "—"
                  )}
                  {r.subjectMatches === true && <div><span className="rs-chip ok">covers a release artifact</span></div>}
                  {r.builderId && <div className="rs-muted">builder {r.builderId}</div>}
                </td>
                <td data-label={t("Recorded")}><When date={r.createdAt} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {write && (
        <div className="rs-body rs-grid cols-2" style={{ borderTop: "1px solid var(--line)" }}>
          <ActionForm action={registerImageAction.bind(null, slug, releaseId)} resetOnSuccess>
            <label className="rs-field">
              <span>{t("Container image")}</span>
              <input className="rs-input rs-mono" name="reference" required placeholder="ghcr.io/acme/agent:1.4.0" />
              <small>{t("Public images; the digest is resolved and attached Sigstore bundles verified. Private registries: use the API or CI template.")}</small>
            </label>
            <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Resolving…")}>{t("Add image")}</SubmitButton></div>
          </ActionForm>
          <ActionForm action={uploadBundleAction.bind(null, slug, releaseId)} resetOnSuccess>
            <label className="rs-field">
              <span>{t("Sigstore bundle (JSON)")}</span>
              <input className="rs-input" type="file" name="bundle" accept=".json,.jsonl,.sigstore,application/json" required />
              <small>cosign --bundle, cosign attest --new-bundle-format, gh attestation download.</small>
            </label>
            <div className="rs-row"><SubmitButton className="rs-btn" pendingLabel={t("Verifying…")}>{t("Verify &amp; attach")}</SubmitButton></div>
          </ActionForm>
        </div>
      )}
    </section>
  );
}
