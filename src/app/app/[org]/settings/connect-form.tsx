"use client";
import Link from "next/link";
import { useActionState, useState } from "react";
import { CopyButton, SubmitButton } from "@/components/app/forms";
import type { ConnectState } from "./integration-actions";
import { useT } from "@/components/i18n";

export interface ProviderOption {
  id: string;
  label: string;
  defaultBaseUrl: string | null;
  baseUrlEditable: boolean;
  baseUrlHint: string;
  tokenHelp: string;
  webhookHelp: string;
}

export function WebhookDetails({ url, secret, help }: { url: string; secret: string; help?: string }) {
  const t = useT();
  return (
    <div className="rs-stack" style={{ gap: 6 }}>
      {help && <p className="rs-small rs-muted" style={{ margin: 0 }}>{help}</p>}
      <span className="rs-small">{t("Webhook URL")}</span>
      <div className="rs-row" style={{ flexWrap: "nowrap" }}>
        <code className="rs-input rs-mono rs-break" style={{ flex: 1, minWidth: 0 }}>{url}</code>
        <CopyButton value={url} />
      </div>
      <span className="rs-small">{t("Secret")}</span>
      <div className="rs-row" style={{ flexWrap: "nowrap" }}>
        <code className="rs-input rs-mono rs-break" style={{ flex: 1, minWidth: 0 }}>{secret}</code>
        <CopyButton value={secret} />
      </div>
    </div>
  );
}

/** Connect GitLab, Bitbucket, Azure DevOps, Gitea/Forgejo or GitHub Enterprise with a token. */
export function ConnectProviderForm({ action, providers }: { action: (s: ConnectState, d: FormData) => Promise<ConnectState>; providers: ProviderOption[] }) {
  const t = useT();
  const [state, submit] = useActionState(action, null);
  const [id, setId] = useState(providers[0]?.id ?? "");
  const p = providers.find((x) => x.id === id) ?? providers[0];
  const done = state?.ok && state.webhookSecret && state.webhookUrl;
  return (
    <form action={submit} className="rs-form" autoComplete="off">
      <label className="rs-field">
        <span>{t("Provider")}</span>
        <select className="rs-select" name="provider" value={id} onChange={(e) => setId(e.target.value)}>
          {providers.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}
        </select>
      </label>
      <label className="rs-field">
        <span>{t("Server URL")}</span>
        <input
          key={p.id}
          className="rs-input rs-mono"
          name="baseUrl"
          type="url"
          defaultValue={p.defaultBaseUrl ?? ""}
          readOnly={!p.baseUrlEditable}
          required={p.baseUrlEditable && !p.defaultBaseUrl}
          placeholder={p.baseUrlHint}
        />
        <small>{p.baseUrlHint}</small>
      </label>
      <label className="rs-field">
        <span>{t("Access token")}</span>
        <input className="rs-input rs-mono" name="token" type="password" required minLength={8} autoComplete="new-password" spellCheck={false} />
        <small>{p.tokenHelp} Read-only access is enough; the token is verified, then stored encrypted.</small>
      </label>
      <label className="rs-row rs-small" style={{ gap: 6, alignItems: "flex-start" }}>
        <input type="checkbox" name="manageWebhooks" defaultChecked style={{ marginTop: 3 }} />
        <span>{t("Create webhooks automatically on imported repositories, so every new release is captured at once. Needs a token that may manage webhooks; otherwise Relaseal falls back to checking every 6 hours and you can add the webhook by hand.")}</span>
      </label>
      <label className="rs-field">
        <span>{t("Name (optional)")}</span>
        <input className="rs-input" name="label" maxLength={80} placeholder={`${p.label} (team or account)`} />
      </label>
      <div className="rs-row"><SubmitButton className="rs-btn primary" pendingLabel={t("Verifying…")}>{t("Connect")}</SubmitButton></div>
      <div aria-live="polite" className="rs-stack" style={{ gap: 8 }}>
        {state?.message && <p className={`rs-alert ${state.ok ? "ok" : "error"}`} style={{ margin: 0 }}>{state.message}</p>}
        {state?.ok && state.importUrl && (
          <p style={{ margin: 0 }}>
            <Link className="rs-btn primary" href={state.importUrl}>{t("Import repositories →")}</Link>
          </p>
        )}
        {done && (
          <details open={!state.manageWebhooks}>
            <summary className="rs-small rs-link" style={{ cursor: "pointer" }}>{state.manageWebhooks ? "Webhook details (only needed if automatic setup is not permitted)" : "Configure the webhook"}</summary>
            <div style={{ marginTop: 8 }}>
              <WebhookDetails url={state.webhookUrl!} secret={state.webhookSecret!} help={providers.find((x) => x.id === state.provider)?.webhookHelp} />
            </div>
          </details>
        )}
      </div>
    </form>
  );
}

/** Rotates a connection's webhook secret and shows the new one once. */
export function RotateSecretForm({ action }: { action: (s: ConnectState, d: FormData) => Promise<ConnectState> }) {
  const t = useT();
  const [state, submit] = useActionState(action, null);
  return (
    <form action={submit} className="rs-stack" style={{ gap: 6 }}>
      <div className="rs-row"><SubmitButton className="rs-btn sm ghost" pendingLabel="…">{t("New webhook secret")}</SubmitButton></div>
      <div aria-live="polite">
        {state?.message && !state.ok && <p className="rs-alert error" style={{ margin: 0 }}>{state.message}</p>}
        {state?.ok && state.webhookSecret && <WebhookDetails url={state.webhookUrl!} secret={state.webhookSecret} />}
      </div>
    </form>
  );
}
