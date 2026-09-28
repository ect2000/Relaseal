# Verification record — 28 September 2026

## Checks executed

| Check               | Result                                                                                         |
| ------------------- | ---------------------------------------------------------------------------------------------- |
| `npm run lint`      | Passed, zero warnings/errors after configuration cleanup                                       |
| `npm run typecheck` | Passed                                                                                         |
| `npm test`          | 4/4 passed: lead normalization, required fields/consent/limits, URL safety, attribution/source |
| `npm run build`     | Passed locally and in Vercel Linux production build                                            |
| `npm run test:e2e`  | 5/5 passed in Chromium, using a local production server at port 3100                           |
| `git diff --check`  | Passed                                                                                         |

E2E covers landing → demo → product → release → SBOM/changes → pilot → persistence → thank-you; all workspace sections; browser back; historical release selection; export download; tab keyboard navigation; modal escape; missing/foreign Origin; malformed URL; oversized request; rate limit; scanner URL handoff; public routes and 404.

Only `example.com` identities were submitted. Local `.data/leads.jsonl` is ignored by Git and excluded from Vercel uploads. No production Supabase was available, so the migration, live RLS and live persistence are **not integration-tested**.

## Responsive and visual QA

Automated document overflow checks at widths **1440, 1280, 1024, 768, 430, 390 and 375** passed on landing and demo. Desktop height 900, mobile height 844; 1280×800 is additionally reviewed during final visual pass. Tables scroll inside their own regions.

Visually inspected complete landing captures, desktop hero, desktop workspace, mobile hero/workspace and reporting package. Corrected accessible sidebar label, text structure in the release diff, a low-contrast sidebar caption, heading order and native-dialog centering. Screenshots were captured with animations disabled so entrance transitions do not appear falsely invisible.

Screenshots/reports remain under local ignored `artifacts/`; they are not production assets. Representative files: `production-desktop.png`, `production-mobile.png`, `demo-390.png`, `production-dialog.png`, `lighthouse-mobile-final.json`, `production-checks.json`.

## Accessibility and performance

- Axe WCAG 2 A/AA, WCAG 2.1 AA and best-practice checks on production landing, demo and pilot: **zero violations** after fixes. Reporting dialog: zero violations.
- Lighthouse mobile against `https://relaseal.vercel.app`: **Performance 100 / Accessibility 100 / Best Practices 100 / SEO 100**, LCP approximately **1.7 seconds** on the measured run.
- These are observed automated results, not a guarantee across every device/network and not a substitute for a human assistive-technology audit.
- Initial Lighthouse launch encountered a Windows Chrome spawn error; launching Chromium through Playwright on a debugging port resolved it. Initial score was 100/98/100/100; heading order correction produced the final scores above.

## Deployment / public checks

- Project: **relaseal**, scope `3eemiliocastejon-gmailcoms-projects`.
- Public alias: **https://relaseal.vercel.app**.
- Local development: **http://localhost:3000**.
- Protected preview `relaseal-1tzjeeoce-3eemiliocastejon-gmailcoms-projects.vercel.app` built successfully and returned HTTP 200 through authenticated Vercel CLI.
- Vercel assigned the first deployment to production automatically because the project was new. Subsequent preview and explicit production deployment were performed.
- Public `/`, `/demo`, `/pilot`, `/privacy`, `/imprint`, `/cra`, `/thank-you`, `/robots.txt`, `/sitemap.xml`, `/opengraph-image`: HTTP 200.
- Public pilot submit button is disabled while storage/operator configuration is missing. No false success is displayed.
- Vercel Analytics enabled through the documented API; project readback contains `enabledAt`. Observed HTTP 200 for a pageview and an FAQ custom event. Automated Chromium needed a normal browser user agent for analytics verification because bot-like sessions are filtered.
- Canonical origin configured as `NEXT_PUBLIC_SITE_URL=https://relaseal.vercel.app`.
- `.vercelignore` explicitly excludes env files, local test data, browser artifacts and test reports from uploads.

## Remaining dependencies

1. Supply `NEXT_PUBLIC_SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`; apply the included SQL migration.
2. Supply `LEGAL_OPERATOR_NAME` and `LEGAL_CONTACT_EMAIL`; publish confirmed additional legal information where applicable. Hosted collection is disabled until identity/contact are set.
3. Verify production database insert/readback/deletion with a designated test record after setup. Review leads manually in Supabase; no notification/email pipeline exists.

Git push succeeded to `origin/main`. Vercel's GitHub integration still requires repository access, so automatic deployments on push are not configured. CLI deployments succeed. Final app deployment `dpl_4bexuRfv8Mgn8qYkrfs6BywKSpSR` is READY and aliased publicly. The final public API check confirmed 503 for a designated fictional request; no live storage was attempted. The final dialog bounding box was centered correctly.

App source commit `6598e1f` matches the deployed application files; the subsequent documentation-only commit records these outcomes. Detailed change history is in `/changes`.
