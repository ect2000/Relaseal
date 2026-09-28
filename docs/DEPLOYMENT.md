# Deployment and operations

## Local

Node 24 LTS (tested with 24.13.1), npm, `npm ci`, `npm run dev`. Open http://localhost:3000. Development leads are persisted under ignored `.data/leads.jsonl`; use fictional data only.

## Supabase

1. Create a project in an appropriate region.
2. Apply `supabase/migrations/202609280001_leads.sql` in the SQL editor or migrations workflow.
3. Configure `NEXT_PUBLIC_SUPABASE_URL` and **server-only** `SUPABASE_SERVICE_ROLE_KEY` in Vercel Production. No public anon key is needed.
4. Publish confirmed operator and contact details. Review privacy notice, processing contracts and actual retention process.
5. Deploy and submit a designated test lead; verify the row then delete it through an authorized server/admin session. Never test against real prospect records.

The migration enables RLS, revokes public/authenticated access, and restricts the rate-limit RPC to the service role. No public SELECT/UPDATE/DELETE policies exist. Rate-limit cleanup happens on the next call. Implement a scheduled retention procedure before volume grows.

## Environment

| Variable                                              | Requirement                                                  |
| ----------------------------------------------------- | ------------------------------------------------------------ |
| `NEXT_PUBLIC_SITE_URL`                                | Public production canonical origin                           |
| `NEXT_PUBLIC_SUPABASE_URL`                            | Production lead capture                                      |
| `SUPABASE_SERVICE_ROLE_KEY`                           | Production lead capture; never client-visible                |
| `LEGAL_OPERATOR_NAME`                                 | Confirmed publishable operator identity                      |
| `LEGAL_CONTACT_EMAIL`                                 | Published privacy/business contact                           |
| `LEGAL_PUBLIC_ADDRESS`                                | Only when a lawful publishable business address is available |
| `NEXT_PUBLIC_POSTHOG_KEY`, `NEXT_PUBLIC_POSTHOG_HOST` | Optional, consent-gated, off by default                      |
| `ALLOW_DEV_LEADS`                                     | Local production-test override only; ignored on Vercel       |

## Vercel

Authenticated CLI flow: `vercel link --yes --project relaseal`, `vercel` (preview), verify, `vercel --prod`. Add environment values with `vercel env add NAME production`, then redeploy. Never commit real env files or put secrets into CLI command history. Enable Web Analytics in Vercel project settings; check events after real traffic arrives.

Current project is already deployed at https://relaseal.vercel.app. Canonical origin and Web Analytics are configured. Pageview and custom-event ingestion returned 200 during verification.

GitHub pushes to `ect2000/Relaseal` work, but Vercel's GitHub integration cannot yet access this repository. Grant the Vercel GitHub App access in the repository/account installation settings, then run `vercel git connect https://github.com/ect2000/Relaseal --yes`. Until then use `vercel deploy --prod` for future changes.

## Failure behavior

- Missing production storage or publishable operator name/contact: disabled form, API 503, no success message.
- Database or limiter unavailable: 503, no success event.
- Invalid form/URL: 400; wrong origin: 403; too many submissions: 429; oversized body: 413.
- No email confirmation or notification service is configured. Pilot owner must review stored leads in Supabase.

## Legal publication gap

No company, registration number, address or contact is invented. Imprint/privacy show only configured details and transparently disclose omissions. The operator must review jurisdiction-specific publication duties before relying on this as a finished legal notice.
