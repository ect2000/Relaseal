import "server-only";
import { env, githubAppConfigured, appSecret } from "../env";
import { GitHubProvider } from "../providers/github/provider";
import { installationToken } from "../providers/github/app";
import { createProvider } from "../providers/registry";
import { createSafeFetch } from "../net/safe";
import { open } from "../crypto";
import type { ProviderId, SourceProvider } from "../providers/types";
import { ServiceError } from "./core";
import { oauthCredential } from "./oauth";

export interface ConnectionLike {
  id?: string;
  organizationId?: string;
  provider: string;
  mode: "public" | "github_app" | "token" | "oauth";
  installationId: number | null;
  baseUrl?: string | null;
  credentialsEnc?: string | null;
}

/** Builds a provider client for a connection. Tokens never leave the server. */
export function providerFor(conn: ConnectionLike): SourceProvider {
  if (conn.mode === "oauth") {
    if (!conn.baseUrl || !conn.credentialsEnc || !conn.id || !conn.organizationId)
      throw new ServiceError("This connection must be authorized again.", "unavailable");
    const cred = oauthCredential({ id: conn.id, organizationId: conn.organizationId, provider: conn.provider, credentialsEnc: conn.credentialsEnc });
    return createProvider(conn.provider as ProviderId, conn.baseUrl, cred, createSafeFetch());
  }
  if (conn.mode === "token") {
    if (!conn.baseUrl || !conn.credentialsEnc) throw new ServiceError("Connection is missing its credentials.", "unavailable");
    let token: string;
    try {
      token = open(conn.credentialsEnc, appSecret());
    } catch {
      throw new ServiceError("Connection credentials cannot be decrypted (was APP_SECRET changed?). Update the token.", "unavailable");
    }
    // Customer-supplied hosts: every connection is address-checked at connect time.
    return createProvider(conn.provider as ProviderId, conn.baseUrl, token, createSafeFetch());
  }
  if (conn.provider !== "github") throw new ServiceError(`Provider ${conn.provider} requires a token connection.`, "unavailable");
  if (conn.mode === "github_app") {
    if (!githubAppConfigured() || !conn.installationId)
      throw new ServiceError("GitHub App is not configured on this deployment.", "unavailable");
    const e = env();
    const id = conn.installationId;
    return new GitHubProvider(() => installationToken({ appId: e.GITHUB_APP_ID!, privateKey: e.GITHUB_APP_PRIVATE_KEY! }, id), fetch, undefined, true);
  }
  // Public mode: read-only access to public repositories. An optional server-side
  // token only raises the rate limit; it is never sent to the browser.
  const token = env().GITHUB_PUBLIC_TOKEN ?? null;
  return new GitHubProvider(async () => token);
}
