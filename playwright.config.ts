import { defineConfig } from "@playwright/test";

// Product E2E needs a disposable PostgreSQL database (E2E_DATABASE_URL). Without it the
// product spec is skipped and the server runs with the workspace disabled.
const e2eDb = process.env.E2E_DATABASE_URL ?? "";

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: false,
  workers: 1,
  timeout: 90000,
  expect: { timeout: 15000 },
  globalSetup: "./tests/e2e/global-setup.ts",
  use: {
    baseURL: "http://localhost:3100",
    viewport: { width: 1440, height: 900 },
    headless: true,
    trace: "retain-on-failure",
  },
  webServer: {
    command: "npm run start -- --port 3100",
    url: "http://localhost:3100",
    reuseExistingServer: false,
    timeout: 60000,
    env: {
      ALLOW_DEV_LEADS: "true",
      NEXT_PUBLIC_SUPABASE_URL: "",
      SUPABASE_SERVICE_ROLE_KEY: "",
      DATABASE_URL: e2eDb,
      ALLOW_SIGNUP: "true",
      APP_SECRET: "e2e-only-secret-not-for-production-0123456789",
      GITHUB_PUBLIC_TOKEN: "",
      // Dummy OAuth app: lets the E2E check the one-click flow up to the provider redirect.
      GITLAB_OAUTH_CLIENT_ID: "e2e-client",
      GITLAB_OAUTH_CLIENT_SECRET: "e2e-secret",
    },
  },
  reporter: [["list"], ["html", { open: "never" }]],
});
