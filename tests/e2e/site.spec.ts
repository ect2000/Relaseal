import { test, expect } from "@playwright/test";
import { readFile, mkdir } from "node:fs/promises";
test("landing → demo → product → passport → pilot → persisted lead", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/?utm_source=qa&utm_campaign=test-pilot");
  await expect(
    page.getByRole("heading", { name: /CRA evidence/ }),
  ).toBeVisible();
  await page
    .getByRole("link", { name: "Explore the demo", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Overview", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Products", exact: true }).click();
  await page.getByRole("button", { name: /Northstar Agent.*Desktop/ }).click();
  await page.getByRole("button", { name: "Open latest release" }).click();
  await expect(
    page.getByRole("heading", { name: "Release Passport", exact: true }),
  ).toBeVisible();
  await page.getByRole("tab", { name: "SBOM", exact: true }).click();
  await expect(page.getByText("openssl", { exact: true })).toBeVisible();
  await page.getByRole("tab", { name: "Changes", exact: true }).click();
  await expect(
    page.getByText("1 vulnerability resolved", { exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Back to Relaseal" }).click();
  await page
    .getByRole("link", { name: "Join the pilot", exact: true })
    .first()
    .click();
  await page.getByLabel("Name", { exact: true }).fill("Relaseal QA");
  await page.getByLabel("Work email").fill("relaseal-qa@example.com");
  await page
    .getByLabel("Company", { exact: true })
    .fill("Example Test Company");
  await page
    .getByLabel("Product URL", { exact: true })
    .fill("https://example.com/test-product");
  await page.getByLabel("Product type").selectOption("Developer tool");
  await page.getByRole("checkbox").check();
  await page.getByRole("button", { name: "Request pilot access" }).click();
  await expect(page).toHaveURL("/thank-you");
  const saved = await readFile(".data/leads.jsonl", "utf8");
  const lead = JSON.parse(saved.trim().split("\n").at(-1)!);
  expect(lead.email).toBe("relaseal-qa@example.com");
  expect(lead.utm_source).toBe("qa");
  expect(lead.test_data).toBe(true);
  expect(errors).toEqual([]);
});
test("demo navigation, history, dialog keyboard and export", async ({
  page,
}) => {
  await page.goto("/demo");
  for (const screen of [
    "Products",
    "Releases",
    "SBOM",
    "Vulnerabilities",
    "Evidence",
    "Incidents",
    "CRA",
    "Settings",
  ]) {
    await page.getByRole("button", { name: screen, exact: true }).click();
    await expect(
      page.getByRole("heading", { name: screen, exact: true }),
    ).toBeVisible();
  }
  await page.goBack();
  await expect(
    page.getByRole("heading", { name: "CRA", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Incidents", exact: true }).click();
  await page.getByRole("button", { name: "Prepare reporting package" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expect(page.getByText("Draft — pending review")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).not.toBeVisible();
  await page.getByRole("button", { name: "Releases", exact: true }).click();
  await page.getByRole("button", { name: "v3.8.11", exact: true }).click();
  await expect(page.locator(".passport-title")).toContainText("v3.8.11");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export demo JSON" }).click();
  expect((await download).suggestedFilename()).toBe(
    "relaseal-demo-passport.json",
  );
  await page.getByRole("tab", { name: "Overview", exact: true }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(
    page.getByRole("tab", { name: "SBOM", exact: true }),
  ).toBeFocused();
});
test("API rejects malformed, cross-origin and oversized submissions; limits valid attempts", async ({
  request,
}) => {
  const valid = {
    name: "Rate Test",
    email: "rate-test@example.com",
    company: "Example",
    product_url: "https://example.com",
    product_type: "Other",
    source: "pilot",
    privacy_acknowledged: true,
  };
  expect((await request.post("/api/leads", { data: valid })).status()).toBe(
    403,
  );
  expect(
    (
      await request.post("/api/leads", {
        headers: { origin: "https://evil.example" },
        data: valid,
      })
    ).status(),
  ).toBe(403);
  expect(
    (
      await request.post("/api/leads", {
        headers: { origin: "http://localhost:3100" },
        data: { ...valid, product_url: "javascript:alert(1)" },
      })
    ).status(),
  ).toBe(400);
  expect(
    (
      await request.post("/api/leads", {
        headers: { origin: "http://localhost:3100" },
        data: { ...valid, message: "x".repeat(17000) },
      })
    ).status(),
  ).toBe(413);
  let status = 0;
  for (let i = 0; i < 6; i++)
    status = (
      await request.post("/api/leads", {
        headers: { origin: "http://localhost:3100" },
        data: valid,
      })
    ).status();
  expect(status).toBe(429);
});
test("responsive landing and demo across requested widths", async ({
  page,
}) => {
  await mkdir("artifacts", { recursive: true });
  for (const width of [1440, 1280, 1024, 768, 430, 390, 375]) {
    await page.setViewportSize({ width, height: width >= 768 ? 900 : 844 });
    await page.goto("/");
    await expect(
      page.getByRole("heading", { name: /CRA evidence/ }),
    ).toBeVisible();
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
    if (width === 1440 || width === 390)
      await page.screenshot({
        path: `artifacts/landing-${width}.png`,
        fullPage: true,
        animations: "disabled",
      });
    if (width === 390) {
      await page
        .getByRole("button", { name: "Open menu", exact: true })
        .click();
      await page
        .getByRole("navigation", { name: "Main navigation" })
        .getByRole("link", { name: "Release Passport" })
        .click();
      await expect(
        page.getByRole("button", { name: "Open menu", exact: true }),
      ).toBeVisible();
    }
    await page.goto("/demo");
    expect(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
    ).toBe(true);
    if (width === 1440 || width === 390)
      await page.screenshot({
        path: `artifacts/demo-${width}.png`,
        fullPage: true,
        animations: "disabled",
      });
    if (width < 640) {
      await page.getByRole("button", { name: "Open workspace menu" }).click();
      await page
        .getByRole("button", { name: "Incidents", exact: true })
        .click();
      await page
        .getByRole("button", { name: "Prepare reporting package" })
        .click();
      await expect(page.getByRole("dialog")).toBeVisible();
      expect(
        await page
          .getByRole("dialog")
          .evaluate((e) => e.getBoundingClientRect().width <= innerWidth),
      ).toBe(true);
      await page.keyboard.press("Escape");
    }
  }
});
test("public routes, SEO and scanner handoff", async ({ page, request }) => {
  for (const route of [
    "/",
    "/demo",
    "/pilot",
    "/thank-you",
    "/privacy",
    "/imprint",
    "/cra",
    "/robots.txt",
    "/sitemap.xml",
    "/opengraph-image",
  ]) {
    const r = await request.get(route);
    expect(r.status(), route).toBe(200);
  }
  expect((await request.get("/not-a-real-route")).status()).toBe(404);
  await page.goto("/");
  await page
    .getByRole("textbox", { name: "Product URL", exact: true })
    .fill("https://example.com/scanner-test");
  await page.getByRole("button", { name: "Check product" }).click();
  await expect(page.getByLabel("Product URL", { exact: true })).toHaveValue(
    "https://example.com/scanner-test",
  );
  await expect(
    page.getByRole("button", { name: "Request early access" }),
  ).toBeVisible();
});
