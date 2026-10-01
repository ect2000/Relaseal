# Competitor analysis

Research date: 2026-10-01. Sources are vendors' own pages unless marked. "Unconfirmed" means not verifiable from the vendor's own site during this research (absent, behind a demo wall, or only from third parties). Feature claims are vendor claims, not tested. Re-verify before using any of this in sales material.

Context: CRA Article 14 reporting has applied since 2026-09-11; remaining obligations (Annex I, technical documentation, conformity assessment) apply from 2027-12-11. Every vendor below now markets against those dates.

## 1. Landscape summary

Legend: Y = confirmed on vendor site, P = partial/limited, N = not offered/not mentioned, ? = unconfirmed.

| Vendor | Category | Target | SBOM | CVE | VEX | Per-release record | Tech file | Art 14 | Git/CI | Pricing public |
|---|---|---|---|---|---|---|---|---|---|---|
| CRA Evidence | CRA-native platform | Manufacturers, importers, distributors | Y (+HBOM) | Y | Y | Y (versions, SBOM diff) | Y | Y | GitHub, GitLab, Jenkins, CLI | N (custom, trial) |
| CRACI | CI runner + SBOM | Teams on GitHub Actions | Y (build-time) | Y | Y | P (per build) | P (exports) | Y (claims submission) | GitHub Actions only | Y (€0.004/build-min) |
| CRA Ready | CRA reporting/AI agent | SaaS ≤500 staff | Y | Y | ? | ? | ? | Y (core) | GitHub, GitLab | P ($49/mo Starter) |
| CRA Bureau | CRA SME self-serve | SME vendors, no compliance team | Y (repo scan) | Y (OSV) | ? | ? | Y (Annex VII, DoC) | Y (deadline tracking) | ? | Y (€99–499/mo) |
| CVD Portal | CRA CVD + Art 14 | EU manufacturers, OSS stewards | P | Y (enrich) | Y | ? | Y | Y (package; manual file) | Webhooks | N |
| Regulus | CRA checklist/docs | Manufacturers | ? | P | ? | N | Y (templates) | P | ? | Y (€2.5k–15k/yr) |
| ONEKEY | Firmware analysis + compliance | Device OEMs (enterprise) | Y (binary) | Y | ? | ? | Y (wizard export) | Y | P (CI/CD) | N |
| Cybellum | Product security platform | Auto, medical, industrial OEMs | Y (binary+source) | Y | Y | ? | Y (evidence) | P (incident resp.) | ? | N |
| Finite State | Device product security | Connected-device OEMs | Y (binary) | Y | Y | ? | P (audit packages) | ? | Y (CI/CD) | N |
| Kosli | Release evidence / SDLC governance | Regulated enterprises (banks) | P (as evidence) | P (scanner attestations) | N | Y (trails, SHA256 artifacts) | N | N | GitHub, GitLab, Bitbucket, Azure DevOps | N (custom) |
| JFrog Evidence | Signed evidence on artifacts/releases | JFrog enterprise customers | Y (Xray) | Y (Xray) | ? | Y (Release Bundle v2) | N | N | GitHub, GitLab, others | Tier-gated (Enterprise+) |
| Anchore Enterprise | SBOM-first SCA | Enterprise, US federal | Y | Y | Y | Y (product versions) | N | N | Y | N |
| Sonatype SBOM Manager | SBOM system of record | Large enterprises | Y | Y | Y | P (version history) | P (reports) | N | Y | N |
| Interlynk | SBOM automation | Regulated (FDA, CRA) | Y | Y | Y | ? | P (compliance checks) | N | Y | Y ($18k/yr for 10 devs) |
| sbomify | SBOM hub + trust center | Engineers/security, SMEs | Y | Y (OSV, DT) | Y | Y (release hierarchies) | N | N | GitHub, GitLab, Bitbucket | P (free tier, OSS self-host) |
| Dependency-Track | OSS SBOM analysis | Anyone (self-host) | Y (CycloneDX) | Y | Y | Y (project versions) | N | N | Y (CI plugins/API) | Free (Apache-2.0) |
| GitHub native | Attestations + SBOM export | All GitHub users | Y (SPDX export) | Y (Dependabot) | N | P (attestations per artifact) | N | N | GitHub only | Bundled |
| Drata / Vanta | GRC automation | SaaS GRC teams | N | N | N | N | P (Drata custom framework) | N | N | Tiered |

Other vendors reviewed in less detail: Keysight SBOM Manager, Manifest Cyber, NetRise (now Dragos), Lineaje, RunSafe, Scribe Security, Snyk, Chainguard, Medcrypt. CRA Direct could not be found: cradirect.com is a parked domain for sale and searches return nothing, so it is treated as non-existent.

## 2. Per-competitor notes

### CRA Evidence (craevidence.com): closest CRA-native rival
- **Positioning:** a full CRA compliance platform with role-based workflows for manufacturers, importers and distributors.
- **Inventory/SBOM:** products are grouped by CRA class (Default/Important I/II/Critical). **Each version records release state, environment and retention tier.** Supports CycloneDX 1.6 and SPDX, plus HBOM.
- **CVE:** knowledge base synced from CVE List, OSV and CISA KEV, with EPSS. Production versions are rescanned when new CVEs appear.
- **VEX:** triage produces draft VEX, which is reviewed in batches and exported as CycloneDX VEX per version.
- **Release diff:** SBOM diff between versions and drift detection, which overlaps directly with Relaseal's "release diff".
- **Tech file:** versioned Annex VII package containing a JSON manifest, SBOMs, attestations, checklist and attribution. Also DoC, risk assessment, and a Digital Product Passport with QR code.
- **Art 14:** ENISA SRP integration and 24h deadline tracking.
- **Integrations:** GitHub Actions, GitLab CI, Jenkins, CLI, webhooks. Bitbucket and Azure DevOps unconfirmed.
- **Audit:** queryable audit trail with CSV export and 10+ year retention. AI unconfirmed.
- **Pricing:** custom only, with a 14-day trial. Enterprise tier adds API and SSO.
- **Strengths:** broadest CRA feature surface, version-centric model, covers the importer/distributor roles.
- **Weaknesses:** no public price, which deters 10–50 person firms. Cryptographic integrity of the release record appears limited to Sigstore references (unconfirmed). Breadth over depth.
- Sources: https://craevidence.com/ , https://craevidence.com/platform , https://craevidence.com/pricing , https://docs.craevidence.com/

### CRACI (craci.com)
- **Positioning:** a drop-in GitHub Actions runner (`runs-on: craci`) whose egress proxy records what the build actually downloads, producing a build-time SBOM. It claims this beats lockfile scanning.
- **Features:** npm, PyPI, Cargo, Go and OCI. SBOM completeness is tracked per job. Shipped SBOMs are continuously re-checked. VEX is supported. Policy gates can block builds. Evidence exports (SBOM, vulnerability records, signed provenance) in PDF, HTML, CSV, XLSX and JSON. CRA, NIS2, FDA and ISO 27001 mappings. CRA page says it submits CRA notifications to authorities on the customer's behalf.
- **Integrations:** GitHub Actions only; others on the roadmap. EU hosting.
- **Pricing:** Pro €0.004 per build minute (1–20 users). Enterprise custom. Startup program with 100k free minutes.
- **Strengths:** very high-fidelity SBOM, zero-config adoption, usage pricing.
- **Weaknesses:** requires replacing the CI runner, which some security teams will refuse. GitHub-only. Tech file and approvals are thin or unconfirmed.
- Sources: https://craci.com/ , https://craci.com/features , https://craci.com/pricing , https://craci.com/solutions/cra-compliance

### CRA Ready (cra-ready.io)
- **Positioning:** CRA compliance for SaaS companies with up to 500 staff. The headline feature is an "AI compliance agent" that monitors, opens cases and drafts 24h/72h ENISA-format reports.
- **Features:** SBOM (CycloneDX/SPDX), vulnerability monitoring and CVD, GitHub/GitLab CI, an immutable audit trail and an evidence vault. External exposure scanning is used as lead generation.
- **Pricing:** Starter $49/month; higher tiers not public.
- **Strengths:** cheap, AI-forward, reporting-first.
- **Weaknesses:** SaaS focus (much SaaS is arguably outside CRA scope). Shallow per-release evidence. VEX and tech file unconfirmed.
- Source: https://www.cra-ready.io/

### CRA Bureau (crabureau.com)
- **Positioning:** self-serve CRA tooling for EU software vendors, hardware brands and plugin publishers with no compliance team.
- **Features:** free scope checker; SBOM from repo analysis; Annex VII files, risk assessment and DoC generation; OSV scanning across 11 ecosystems; Art 14 deadline tracking; portfolio view.
- **Pricing:** Free (watermarked drafts). €99/month for 1 product, €249 for 10, €499 for 100. €2,900 done-for-you technical file.
- **Strengths:** price-anchored directly at Relaseal's wedge segment; document output.
- **Weaknesses:** repo-scan SBOMs are not tied to built artifacts. VEX, approvals and CI integration unconfirmed.
- Source: https://crabureau.com/

### CVD Portal (cvdportal.com)
- **Focus:** CVD intake (white-label portal, 48h acknowledgement), Art 14 tracking with CVE/EPSS/KEV enrichment and CSAF generation, and ENISA SRP package assembly (the final filing stays manual). Also tech file and DoC, SBOM/VEX support, a free product classifier, and MCP tools for researchers. Pricing tiers exist but numbers are not public.
- **Relevance:** strong on the post-market and reporting side; weak on build/release evidence.
- Source: https://cvdportal.com/

### Regulus (goregulus.com)
- **Focus:** applicability checker, classification, requirements matrix, Annex templates, DoC generator. Basic €2,500/yr, Pro €15,000/yr. No SBOM/CVE/VEX ingestion found.
- **Relevance:** a pure checklist-and-templates player, and the clearest example of the commoditized layer.
- Source: https://goregulus.com/

### ONEKEY (onekey.com)
- **Positioning:** a product cybersecurity and compliance platform (OCP) built on automated binary and firmware analysis that needs no source code.
- **Features:** SBOM generation and import; CVE and zero-day detection; impact analysis. The patent-pending Compliance Wizard covers CRA, IEC 62443-4-2, ETSI EN 303 645 and UNECE R155, and exports compliance packages and statements. Also Art 14 reporting automation, CI/CD integration, licensing, pentest/consulting, and a "CRA Fast Start" offer.
- **Pricing:** custom, subscription plus advisory (third-party listing). VEX unconfirmed.
- **Strengths:** firmware depth, EU (German) credibility with device OEMs, regulatory wizard.
- **Weaknesses:** enterprise sales motion. Firmware-image-centric rather than git/CI-release-centric. Price likely above 10–50 person firms (unconfirmed).
- Sources: https://www.onekey.com/ , https://www.onekey.com/feature/onekey-compliance-wizard , https://www.onekey.com/press-release/onekey-launches-cra-fast-start-to-help-manufacturers-prepare-for-eu-cyber-resilience-act

### Cybellum (cybellum.com)
- **Positioning:** product security platform for automotive, medical and industrial OEMs (customers named include BMW, Audi and Siemens).
- **Features:** high-fidelity SBOM merging binary, source and uploads, with an approval workflow; vulnerability triage linked to TARA, pentest and fuzzing results; automated VEX generation; compliance evidence for FDA, ISO 21434, CRA and 50+ standards; post-market monitoring and incident response; AI-assisted mitigation.
- **Ownership:** LG Electronics majority ownership is reported by the press but unconfirmed on Cybellum's own site.
- **Pricing:** not public.
- **Weaknesses for Relaseal's segment:** enterprise OEM pricing and complexity; not developer/CI-first.
- Sources: https://cybellum.com/ , https://cybellum.com/blog/cybellum-announces-availability-of-automated-vex-generation/

### Finite State (finitestate.io)
- **Positioning:** "product security OS" for connected devices; the message is that unprovable security does not count.
- **Features:** binary SBOM across 50+ ISAs plus source SCA; VEX; reachability analysis; CRA, FDA and NIST audit packages; CI/CD integration; Copilot and AgentOS (AI).
- **Pricing:** not public.
- **Weaknesses:** US- and enterprise-oriented. Art 14 workflow unconfirmed.
- Source: https://finitestate.io/

### Kosli (kosli.com): closest architectural analog
- **Positioning:** now "governance infrastructure for AI SDLC". Tamper-evident evidence of every software change, mapped to controls. Named in Gartner's 2026 Market Guide for DevOps Continuous Compliance Automation.
- **Model:** Flows are processes and Trails are their runs, keyed by commit, PR or ticket. Artifacts are identified by SHA256 fingerprint. Attestations cover JUnit, Snyk, Sonar, PR and approvals, plus custom ones with jq. There is an Evidence Vault, runtime environment snapshots linking running artifacts back to trails, policy-as-code gates, and downloadable audit packages (tar).
- **Integrations:** tool-agnostic across GitHub, GitLab, Bitbucket, Azure DevOps, Kubernetes, serverless and mainframe.
- **CRA:** no CRA-specific content found (no SBOM/VEX lifecycle, tech file or Art 14).
- **Target:** tier-1 banks and regulated enterprise, with SOX and FINOS controls. Deutsche Bank is an investor.
- **Pricing:** custom annual contract based on recorded data and retention. Third-party listings cite Team about $1,000/yr (unconfirmed).
- **Strengths:** mature, cryptographically anchored release evidence; the "what is running and how it got there" story.
- **Weaknesses for the CRA wedge:** no product, regulation or vulnerability-handling layer; bank-centric go-to-market. It could add a CRA flow template quickly.
- Sources: https://www.kosli.com/ , https://docs.kosli.com/understand_kosli/how_kosli_works , https://www.kosli.com/pricing/

### JFrog Evidence Collection + Xray + AppTrust
- **Features:** cryptographically signed evidence (attestations) attached to artifacts, builds, packages, application versions and Release Bundle v2. Xray generates SBOMs and scan evidence; AppTrust gates releases on that evidence. Partner evidence comes from GitHub, GitLab and Sonar.
- **Licensing:** external evidence needs an Enterprise+ licence; Xray evidence needs Pro X.
- **Gaps:** no CRA tech file or Art 14 workflow found.
- **Threat:** effectively "release passport" for JFrog shops, but locked to Artifactory and expensive tiers.
- Source: https://docs.jfrog.com/governance/docs/evidence-management

### Anchore Enterprise
- **Features:** SBOM-first SCA built on Syft and Grype; centralized SBOMs with historical records per product and version; VEX; policy; aggregated CycloneDX 1.6 / SPDX 2.3 export; markets CRA readiness (v6.x, including AI-model SBOMs).
- **Gaps:** no tech file or Art 14. Pricing not public.
- Sources: https://anchore.com/ , https://anchore.com/compliance/eu-cra-compliance-checklist/

### Sonatype SBOM Manager
- **Features:** SBOM system of record covering ingest, generation, version history, VEX annotation, license obligations, AIBOM, and compliance dashboards (CRA, DORA, NIS2).
- **Target:** large enterprise. Pricing not public.
- Source: https://www.sonatype.com/products/sonatype-sbom-manager

### Interlynk
- **Features:** SBOM automation, quality scoring, VEX, supplier monitoring, embedded C/C++ SBOM; FDA 524B, CRA and NTIA checks; free tier.
- **Pricing:** published per active developer: $18k/yr for 10, $36k for 25, $60k for 50, $100k for 100. Sold on AWS Marketplace.
- Sources: https://www.interlynk.io/solutions/cyber-resilience-act , https://aws.amazon.com/marketplace/pp/prodview-n6mc7symiq2rm

### sbomify
- **Features:** SBOM hub with release hierarchies; open-source GitHub Action across 17 ecosystems; VEX; CBOM; Transparency Exchange API (TEA); branded trust center; GitHub, GitLab, Bitbucket and Docker; tokenless OIDC publishing.
- **Model:** open source and self-hostable, with a free cloud tier.
- **Relevance:** cheap, developer-friendly distribution of SBOMs. Not a compliance workflow.
- Source: https://sbomify.com/

### OWASP Dependency-Track (open source)
- **Features:** CycloneDX ingestion via API, CI plugins or UI; portfolio of projects and versions; vulnerability sources (NVD, OSS Index, GitHub Advisories, Snyk, OSV); expression-based policy engine; integrity verification (v5.x); Jira/DefectDojo/Slack integrations. Free under Apache-2.0.
- **Relevance:** sets the price floor for "SBOM + CVE matching per version". Relaseal should integrate with it, not compete with it.
- Source: https://dependencytrack.org/

### GitHub native
- **Features:** artifact attestations via Sigstore (build provenance and SBOM attestations, verified with `gh attestation verify`); dependency-graph SBOM export as SPDX 2.3 (UI or REST; the synchronous export endpoint is being closed down on 2026-11-13 in favour of async); Dependabot alerts.
- **Gaps:** no product/release compliance record, VEX workflow or CRA layer.
- **Relevance:** GitHub supplies the raw signals Relaseal's GitHub-first connector should consume.
- Sources: https://docs.github.com/en/actions/concepts/security/artifact-attestations , https://docs.github.com/en/rest/dependency-graph/sboms

### Drata / Vanta
- **Drata:** its own guidance says CRA can be modelled as a custom framework (Annex I mapped to controls). No native SBOM, VEX or Art 14 support.
- **Vanta:** no CRA framework found on its site (unconfirmed / likely absent).
- **Relevance:** they own org-level GRC (SOC 2/ISO). CRA's product-level obligations are a poor fit for them today, but they are a channel or integration target and a future threat.
- Source: https://drata.com/learn/cyber-essentials/cyber-resilience-act

### Others (brief)
- **Keysight SBOM Manager:** binary SBOM for firmware and containers, VEX, explicitly CRA-led launch, plus CRA security evaluation services. https://www.keysight.com/us/en/products/services/device-vulnerability-analysis-services/security-certifications/eu-cyber-resilience-act-security-evaluation.html
- **Manifest Cyber:** SBOM/AIBOM for software you build and buy; supplier risk via binary analysis; GitHub integration. CRA and VEX specifics unconfirmed. https://www.manifestcyber.com/
- **NetRise (acquired by Dragos, per its site):** binary SBOM and provenance for critical infrastructure; CRA content. https://www.netrise.io/
- **Lineaje:** SBOM/AIBOM/CBOM, autonomous remediation, US EO14028 attestation focus. https://www.lineaje.com/
- **RunSafe:** C/C++ and firmware build-time SBOM (Yocto, QNX, VxWorks) plus runtime memory-safety protection; markets CRA. https://runsafesecurity.com/
- **Scribe Security:** signed evidence and attestations (Valint, with OCI registry as evidence store) plus policy evaluation; GitHub Actions and Bitbucket pipes exist. scribesecurity.com currently redirects to resilience-sec.com, so company status is unconfirmed. https://github.com/scribe-security/action-evidence
- **Snyk:** CycloneDX/SPDX SBOM export and a CRA explainer; no CRA workflow found. https://snyk.io/blog/understanding-the-eus-cyber-resilience-act-cra/
- **Chainguard:** hardened images with signed SBOMs, which reduce the CRA burden for container-based products. It is an upstream evidence source, not a competitor.
- **Medcrypt:** medical device security (FDA); no 2026 CRA product confirmed.

## 3. What is commoditized

Be honest in positioning: none of the following differentiates Relaseal on its own.

- **SBOM generation:** Syft, cdxgen, GitHub export and the sbomify Action are free. Binary/firmware SBOM is a specialist moat owned by ONEKEY, Finite State, Cybellum, NetRise, Keysight and RunSafe.
- **SBOM ingestion, storage and per-version inventory:** Dependency-Track does this for free; every SBOM vendor has it.
- **CVE matching and enrichment** (NVD/OSV/GHSA + EPSS + KEV) and continuous re-scanning of shipped versions: table stakes.
- **VEX authoring and export** (CycloneDX VEX, CSAF): offered by CRA Evidence, Cybellum, Finite State, Anchore, Sonatype, Interlynk, sbomify and CRACI.
- **CRA scope/classification checkers, requirement checklists, Annex VII/DoC templates:** free tools from CRA Bureau, CVD Portal, Regulus and others.
- **Art 14 deadline timers and ENISA-format drafts:** at least five vendors offer these. Direct SRP submission is claimed by a few.
- **"Immutable audit trail" and "evidence vault" claims:** nearly universal in marketing.
- **"AI agent" drafting reports and triage:** CRA Ready, Finite State, Cybellum and Lineaje already market it. AI alone will not differentiate.
- **SBOM diff between versions:** CRA Evidence already ships it.

## 4. Why would a company choose Relaseal instead?

**The honest answer today:** no buyer would choose Relaseal on features yet, because ingestion, scanners and CI collection are still planned (see `docs/PRODUCT.md`). The defensible gap in the market is **not more SBOM/CVE tooling**. It is a gap no vendor fills well:

- CRA-native tools (CRA Evidence, CRA Bureau, CRA Ready) model *products and documents* and attach SBOMs to versions. Their release record is a folder of uploads, not a verifiable, build-anchored object.
- Release-evidence tools (Kosli, JFrog Evidence, Scribe) have a cryptographically anchored release record but no CRA layer: no vulnerability-handling lifecycle, support period, tech file or Art 14. They are also aimed at banks or JFrog enterprise buyers.
- Device security platforms (ONEKEY, Cybellum, Finite State) are deep but enterprise-priced and firmware-image-centric.

**A credible Relaseal pitch for 10–250 person manufacturers:** "Kosli-grade release evidence, CRA-native, at SME price, on top of the tools you already use." A buyer picks Relaseal if:
1. they want **one verifiable answer per shipped release** to the market surveillance question "what exactly did you ship, what did you know, and what did you decide", rather than a document generator;
2. they already have scanners (Dependabot, Trivy, Snyk, Dependency-Track) and refuse another scanner or a CI runner swap (unlike CRACI);
3. they need an affordable, self-serve price comparable to CRA Bureau and below ONEKEY, Cybellum or Interlynk.

**Recommendations to sharpen differentiation:**
1. **Release is the unit of record.** Key every passport on (commit SHA, tag, CI run ID, artifact SHA256), like Kosli fingerprints. Every SBOM, VEX decision, approval and document hangs off that key. Never accept a "floating" SBOM upload without binding it to an artifact digest.
2. **Deterministic passport digest.** Canonicalize the passport (e.g. JCS/RFC 8785), hash it, and sign it with Sigstore/in-toto. Publish it as an attestation on the artifact and anchor it in a transparency log for private use. Anyone, including an auditor or customer, can then verify a passport offline with a CLI. This is something CRA Evidence and CRA Bureau do not clearly offer.
3. **Release diff as a first-class compliance artefact.** CRA Evidence diffs SBOMs; Relaseal should diff the *whole passport*: components, vulnerabilities, VEX decision changes, approvals, support-period changes and evidence gaps. The point is to answer Annex I/II "security update" and substantial-modification questions.
4. **VEX decisions as evidence with provenance.** Record who decided, on which evidence, and which release they apply to. Carry decisions forward across releases until invalidated. Export CSAF VEX derived from the passport.
5. **Evidence graph reuse across frameworks.** Model evidence nodes once (test run, pentest, approval, SBOM) and map them to CRA Annex I, then IEC 62443-4-1, EN 18031 (RED), FDA 524B and ISO 27001. This answers Drata/Vanta (org-level) with product-level reuse.
6. **Works around existing tools.** Ingest GitHub attestations and dependency-graph SBOMs (migrate to the async API before 2026-11-13), Dependabot, Trivy/Grype/Snyk output and Dependency-Track projects. Offer a 5-minute GitHub App setup. Make GitLab the second connector early, because CRACI and many SME tools are GitHub-only.
7. **Art 14 workflow seeded from the passport.** When a CVE becomes "actively exploited" (KEV), immediately list the affected *shipped* releases and pre-fill the 24h/72h/14-day drafts. Do not compete as a CVD portal; integrate with one.
8. **Transparent SME pricing** in the €100–500/month range, set against CRA Bureau and CRA Ready, with a free tier capped by product or release count.
9. **Do not lead with AI.** Use it quietly (VEX justification drafts, tech-file narrative) on top of deterministic evidence; "deterministic" is the counter-positioning.

## 5. Risks: where competitors are already strong

- **CRA Evidence** already ships version-centric SBOMs, SBOM diff, per-version VEX export, Annex VII packages and ENISA integration. It is the most likely head-to-head loss. Relaseal must win on verifiability, integration depth and price transparency.
- **Kosli** could add a CRA flow template and SBOM/VEX attestation types and own "release evidence for CRA" with a mature product and multi-SCM support. Watch its changelog. Its bank focus is the only current barrier.
- **JFrog** customers get signed release evidence plus Xray SBOM/VEX inside a tool they already pay for.
- **GitHub/GitLab** could absorb the release-evidence layer natively (attestations + SBOM + security advisories). If GitHub ships a "release compliance" view, a thin GitHub-only Relaseal is at risk. Multi-provider support and the CRA layer are the hedge.
- **Device makers with firmware:** ONEKEY, Cybellum, Finite State and Keysight own binary analysis. Relaseal cannot credibly produce firmware SBOMs and should ingest theirs.
- **Price floor:** CRA Bureau (€99/month) and CRA Ready ($49/month) anchor SME expectations low. Dependency-Track is free for SBOM + CVE.
- **Reporting-first buyers** after the 2026-09-11 Art 14 start may buy CRA Ready, CVD Portal or CRACI first and see Relaseal as redundant until the 2027 tech-file deadline.
- **Crowding:** many small CRA-named startups (CRA Ready, CRA Bureau, CRA Evidence, CRACI, CVD Portal, Regulus) compete for the same SME attention. Consolidation and price pressure are likely before December 2027.
