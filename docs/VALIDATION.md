# Business validation

Primary metric: **PAID PILOTS**. Page views, GitHub stars and waitlist size are not success criteria.

Illustrative funnel, not achieved results:

100 target companies → 40 contacted → 10 replies → 5 conversations → 3 demos → 1 paid pilot.

## Qualify a prospect

Identify a distributed product, its EU availability, engineering owner, release cadence, existing SBOM/security workflow, current evidence burden and willingness to fund a bounded pilot. Avoid assuming legal scope from a company website.

## Three experiments

1. Select 30 manufacturers of desktop, self-hosted, developer or connected products. Write down one concrete release-evidence hypothesis per company.
2. Conduct 5 workflow interviews; ask for their most recent release evidence assembly, time spent, owner and upcoming external request. Show the demo after understanding the workflow.
3. Offer one fixed-scope paid pilot with an agreed deliverable, owner, deadline and price discussed directly. Measure signed/paid commitments, not compliments.

## Analytics funnel

`hero_pilot_clicked`, `hero_demo_clicked`, `demo_opened`, `demo_release_opened`, `pilot_form_started`, `pilot_form_submitted`, `scanner_interest_clicked`, `official_source_clicked`, `faq_opened`.

Form success events fire only after the server confirms persistence. Attribution stores campaign fields and referrer origin. No names, emails, messages or full product URLs enter analytics events. Optional PostHog stays off without consent. Vercel Web Analytics must also be enabled in the project dashboard.
