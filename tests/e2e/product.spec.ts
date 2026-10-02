import { test, expect } from "@playwright/test";
import path from "node:path";
import { TEST_USER } from "./fixtures";

// Phase 1 critical path against a real database:
// sign up → organization → product → release → SBOM → Release Passport → decisions → export.
test.skip(!process.env.E2E_DATABASE_URL, "E2E_DATABASE_URL not set; product workspace disabled");

test("signup → org → product → release → SBOM → passport → export", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto("/signup");
  await page.getByLabel("Name").fill(TEST_USER.name);
  await page.getByLabel("Work email").fill(TEST_USER.email);
  await page.getByLabel("Password").fill(TEST_USER.password);
  await page.getByRole("button", { name: "Create account" }).click();

  await expect(page.getByRole("heading", { name: "Name your organization" })).toBeVisible();
  await page.getByLabel("Organization name").fill("Northstar Devices GmbH (E2E)");
  await page.getByRole("button", { name: "Create organization" }).click();
  await expect(page.getByRole("heading", { name: "Add your first product" })).toBeVisible();

  await page.getByRole("link", { name: "Add product" }).click();
  await page.getByLabel("Product name").fill("Northstar Agent");
  await page.getByLabel("Product type").selectOption("desktop");
  await page.getByRole("button", { name: "Create product" }).click();
  await expect(page.getByRole("heading", { name: "Northstar Agent", level: 1 })).toBeVisible();

  // Manual release (no repository): founding-pilot onboarding path.
  await page.getByLabel("Version").fill("v3.8.12");
  await page.getByLabel(/Commit SHA/).fill("f83ac21f83ac21f83ac21f83ac21f83ac21f83ac");
  await page.getByRole("button", { name: "Add release" }).click();
  await expect(page.getByText("Release v3.8.12 created.")).toBeVisible();
  await page.getByRole("link", { name: "v3.8.12" }).click();

  await expect(page.getByRole("heading", { name: "v3.8.12", level: 1 })).toBeVisible();
  await expect(page.getByText("Evidence completeness").first()).toBeVisible();

  await page.getByLabel(/CycloneDX or SPDX JSON/).setInputFiles(path.join(__dirname, "..", "fixtures", "sample.cdx.json"));
  await page.getByRole("button", { name: "Import SBOM" }).click();
  await expect(page.getByText(/SBOM imported: 4 components/)).toBeVisible();

  await page.getByRole("link", { name: /Components/ }).click();
  await expect(page.getByRole("cell", { name: "lodash", exact: true })).toBeVisible();
  await expect(page.getByRole("cell", { name: "WTFPL", exact: true }).first()).toBeVisible();

  // The OSV scan runs as a background job right after the upload.
  const passportUrl = page.url().split("?")[0];
  await expect(async () => {
    await page.goto(`${passportUrl}?tab=vulnerabilities`);
    // lodash 4.17.20 has published advisories in OSV (e.g. CVE-2021-23337).
    await expect(page.getByText("CVE-2021-23337").first()).toBeVisible({ timeout: 3000 });
  }).toPass({ timeout: 45000 });

  await page.goto(`${passportUrl}?tab=evidence`);
  await expect(page.getByText(/Evidence ledger/)).toBeVisible();
  await expect(page.getByText(/CycloneDX SBOM \(4 components\)/)).toBeVisible();

  const res = await page.request.get(page.url().split("?")[0] + "/export?format=json");
  expect(res.status()).toBe(200);
  const doc = await res.json();
  expect(doc.schema).toBe("relaseal.passport/v1");
  expect(doc.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  expect(doc.release.commit).toBe("f83ac21f83ac21f83ac21f83ac21f83ac21f83ac");
  expect(doc.sboms[0].components).toBe(4);
  expect(doc.notice).toMatch(/not a certificate/);

  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByText(/Chain verified/)).toBeVisible();
  await expect(page.getByRole("cell", { name: "sbom.imported" })).toBeVisible();

  // Public API: create a token in settings, register a release and read it back.
  const org = new URL(page.url()).pathname.split("/")[2];
  await page.goto(`/app/${org}/settings/developers`);
  await page.locator("input[name=name]").fill("e2e pipeline");
  await page.getByRole("button", { name: "Create token" }).click();
  const token = (await page.locator("code", { hasText: /^rsl_/ }).textContent())!.trim();
  expect(token).toMatch(/^rsl_[0-9a-f]{8}_/);
  const headers = { Authorization: `Bearer ${token}` };
  expect((await page.request.get("/api/v1/products", { headers: { Authorization: "Bearer rsl_00000000_invalidinvalidinvalidinvalidinv" } })).status()).toBe(401);
  const created = await page.request.post("/api/v1/products/northstar-agent/releases", { headers, data: { version: "v3.8.13", commitSha: "a".repeat(40) } });
  expect(created.status()).toBe(200);
  const { id } = await created.json();
  const passport = await (await page.request.get(`/api/v1/releases/${id}`, { headers })).json();
  expect(passport.release.version).toBe("v3.8.13");
  expect(passport.digest).toMatch(/^sha256:/);
  const list = await (await page.request.get("/api/v1/products/northstar-agent/releases", { headers })).json();
  expect(list.total).toBe(2);

  // Two-factor authentication: enroll, sign out, sign in with a TOTP code.
  await page.goto("/app/account");
  await page.getByRole("button", { name: "Set up two-factor authentication" }).click();
  const secret = (await page.locator("code").first().textContent())!.trim();
  const { hotp } = await import("../../src/server/auth/totp");
  await page.getByLabel("6-digit code").fill(hotp(secret, Math.floor(Date.now() / 30_000)));
  await page.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText(/recovery codes/)).toBeVisible();
  await page.goto(`/app/${org}`);
  await page.getByRole("button", { name: "Sign out" }).click();
  await page.waitForURL(/\/login/);
  await page.getByLabel("Email").fill(TEST_USER.email);
  await page.getByLabel("Password").fill(TEST_USER.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByLabel("Authentication code")).toBeVisible();
  await expect(page.getByLabel("Email")).toHaveValue(TEST_USER.email);
  await page.getByLabel("Authentication code").fill(hotp(secret, Math.floor(Date.now() / 30_000) + 1));
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(/\/app\//);

  // Code-host connectors: SaaS URLs are fixed, private targets are refused server-side.
  await page.goto(`/app/${org}/settings`);
  await expect(page.getByText("One-click connect")).toBeVisible();
  await expect(page.getByText("Or connect with an access token")).toBeVisible();
  await page.getByLabel("Provider").selectOption("bitbucket");
  await expect(page.getByLabel("Server URL")).toHaveValue("https://bitbucket.org");
  await expect(page.getByLabel("Server URL")).toHaveAttribute("readonly", "");
  await page.getByLabel("Provider").selectOption("gitlab");
  await page.getByLabel("Server URL").fill("https://10.0.0.7");
  await page.getByLabel("Access token").fill("glpat-e2e-not-real");
  await page.locator("form", { has: page.getByLabel("Access token") }).getByRole("button", { name: "Connect", exact: true }).click();
  await expect(page.getByText("Private or local addresses are not allowed.")).toBeVisible();

  // One-click OAuth: the start route redirects to GitLab with PKCE and a browser-bound state.
  await expect(page.getByRole("button", { name: "Connect with GitLab" })).toBeVisible();
  const start = await page.request.get(`/api/integrations/oauth/gitlab/start?org=${org}&hooks=1`, { maxRedirects: 0 });
  expect(start.status()).toBe(307);
  const authorize = new URL(start.headers()["location"]);
  expect(authorize.origin + authorize.pathname).toBe("https://gitlab.com/oauth/authorize");
  expect(authorize.searchParams.get("client_id")).toBe("e2e-client");
  expect(authorize.searchParams.get("scope")).toBe("api read_user");
  expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
  expect(start.headers()["set-cookie"]).toMatch(/rs_oauth=.+HttpOnly/i);
  // A callback without the matching browser cookie is rejected.
  const forged = await page.context().browser()!.newContext();
  const forgedReq = await forged.request.get(`http://localhost:3100/api/integrations/oauth/gitlab/callback?code=x&state=${encodeURIComponent(authorize.searchParams.get("state")!)}`, { maxRedirects: 0 });
  expect(forgedReq.headers()["location"] ?? "").toMatch(/login|invalid_state/);
  await forged.close();

  // Repositories page is reachable and explains what to do without integrations.
  await page.goto(`/app/${org}/repositories`);
  await expect(page.getByRole("heading", { name: "Repositories", level: 1 })).toBeVisible();

  // Unauthenticated access is redirected; foreign org slugs are not found.
  const anon = await page.context().browser()!.newContext();
  const anonPage = await anon.newPage();
  const r = await anonPage.goto("http://localhost:3100/app/northstar-devices-gmbh-e2e");
  expect(anonPage.url()).toContain("/login");
  expect(r?.status()).toBeLessThan(500);
  await anon.close();

  expect(errors).toEqual([]);
});
