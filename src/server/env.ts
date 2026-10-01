import "server-only";
import { z } from "zod";

// Server environment, validated lazily so that the marketing site keeps working
// when product infrastructure is not configured.
const schema = z.object({
  DATABASE_URL: z.string().url().optional(),
  APP_SECRET: z.string().min(32).optional(),
  ALLOW_SIGNUP: z.enum(["true", "false"]).default("false"),
  CRON_SECRET: z.string().min(16).optional(),
  GITHUB_APP_ID: z.string().regex(/^\d+$/).optional(),
  GITHUB_APP_SLUG: z.string().regex(/^[a-z0-9-]+$/).optional(),
  GITHUB_APP_PRIVATE_KEY: z.string().optional(),
  GITHUB_APP_CLIENT_ID: z.string().optional(),
  GITHUB_APP_CLIENT_SECRET: z.string().optional(),
  GITHUB_WEBHOOK_SECRET: z.string().min(16).optional(),
  GITHUB_PUBLIC_TOKEN: z.string().optional(),
  // OAuth apps for one-click connections (each provider is enabled when its id+secret are set).
  GITLAB_OAUTH_CLIENT_ID: z.string().optional(),
  GITLAB_OAUTH_CLIENT_SECRET: z.string().optional(),
  GITLAB_OAUTH_URL: z.string().url().default("https://gitlab.com"),
  BITBUCKET_OAUTH_CLIENT_ID: z.string().optional(),
  BITBUCKET_OAUTH_CLIENT_SECRET: z.string().optional(),
  AZURE_OAUTH_CLIENT_ID: z.string().optional(),
  AZURE_OAUTH_CLIENT_SECRET: z.string().optional(),
  AZURE_OAUTH_TENANT: z.string().regex(/^[A-Za-z0-9.-]+$/).default("organizations"),
  GITEA_OAUTH_CLIENT_ID: z.string().optional(),
  GITEA_OAUTH_CLIENT_SECRET: z.string().optional(),
  GITEA_OAUTH_URL: z.string().url().default("https://codeberg.org"),
  // Billing (Stripe). Without STRIPE_SECRET_KEY the deployment has no plan limits (self-hosted).
  STRIPE_SECRET_KEY: z.string().optional(),
  STRIPE_WEBHOOK_SECRET: z.string().optional(),
  STRIPE_PRICE_TEAM: z.string().optional(),
  STRIPE_PRICE_BUSINESS: z.string().optional(),
  RESEND_API_KEY: z.string().optional(),
  EMAIL_FROM: z.string().optional(),
  AI_PROVIDER: z.enum(["none", "anthropic", "openai"]).default("none"),
  ANTHROPIC_API_KEY: z.string().optional(),
  ANTHROPIC_MODEL: z.string().default("claude-opus-5-5"),
  OPENAI_API_KEY: z.string().optional(),
  OPENAI_MODEL: z.string().optional(),
});

export type ServerEnv = z.infer<typeof schema>;
let cached: ServerEnv | undefined;

export function env(): ServerEnv {
  if (cached) return cached;
  const raw = Object.fromEntries(
    Object.entries(process.env).filter(([, v]) => v !== undefined && v !== ""),
  );
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const fields = parsed.error.issues.map((i) => i.path.join(".")).join(", ");
    throw new Error(`Invalid server environment: ${fields}`);
  }
  cached = parsed.data;
  return cached;
}

export function productConfigured() {
  return Boolean(env().DATABASE_URL);
}

export function githubAppConfigured() {
  const e = env();
  return Boolean(
    e.GITHUB_APP_ID &&
      e.GITHUB_APP_SLUG &&
      e.GITHUB_APP_PRIVATE_KEY &&
      e.GITHUB_APP_CLIENT_ID &&
      e.GITHUB_APP_CLIENT_SECRET &&
      e.GITHUB_WEBHOOK_SECRET &&
      e.APP_SECRET,
  );
}

export function appSecret(): string {
  const s = env().APP_SECRET;
  if (s) return s;
  if (process.env.NODE_ENV === "development" || process.env.NODE_ENV === "test") return "relaseal-development-secret-do-not-use";
  throw new Error("APP_SECRET is required in production");
}

/** Test hook: forget the parsed environment after changing process.env. */
export function resetEnvCache() {
  cached = undefined;
}
