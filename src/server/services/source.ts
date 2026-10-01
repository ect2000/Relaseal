import "server-only";
import { env, githubAppConfigured } from "../env";
import { GitHubProvider } from "../providers/github/provider";
import { installationToken } from "../providers/github/app";
import type { SourceProvider } from "../providers/types";
import { ServiceError } from "./core";

export interface ConnectionLike {
  provider: string;
  mode: "public" | "github_app";
  installationId: number | null;
}

/** Builds a provider client for a connection. Tokens never leave the server. */
export function providerFor(conn: ConnectionLike): SourceProvider {
  if (conn.provider !== "github") throw new ServiceError(`Provider ${conn.provider} is not supported yet.`, "unavailable");
  if (conn.mode === "github_app") {
    if (!githubAppConfigured() || !conn.installationId)
      throw new ServiceError("GitHub App is not configured on this deployment.", "unavailable");
    const e = env();
    const id = conn.installationId;
    return new GitHubProvider(() => installationToken({ appId: e.GITHUB_APP_ID!, privateKey: e.GITHUB_APP_PRIVATE_KEY! }, id));
  }
  // Public mode: read-only access to public repositories. An optional server-side
  // token only raises the rate limit; it is never sent to the browser.
  const token = env().GITHUB_PUBLIC_TOKEN ?? null;
  return new GitHubProvider(async () => token);
}
