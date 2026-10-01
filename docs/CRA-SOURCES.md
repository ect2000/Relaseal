# CRA claim register

Reviewed: **2026-10-01** (all entries below consulted on 2026-10-01 unless stated). Official sources only. Copy is centralized in `src/lib/cra.ts`; extended context is in `src/app/cra/page.tsx`. Recheck before changing regulatory copy. Relaseal is an independent technical tool, not a certification or legal determination. Paraphrases below are summaries for engineering use; the Official Journal text prevails.

## Sources

| Alias | Document | URL | Retrieval note |
| --- | --- | --- | --- |
| **CRA** | Regulation (EU) 2024/2847 (Cyber Resilience Act), OJ L, 2024/2847, 20.11.2024 | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng | EUR-Lex HTML/ELI endpoints returned an empty anti-bot response (HTTP 202, 0 bytes). Full OJ XHTML was retrieved from the Publications Office content negotiation endpoint `http://publications.europa.eu/resource/celex/32024R2847` (same OJ text, CONVEX file `L_202402847EN.000101.fmx.xml`). Every CRA article/annex claim below was checked against that text. |
| **IR 2025/2392** | Commission Implementing Regulation (EU) 2025/2392 of 28 November 2025 on the technical description of the categories of important and critical products (OJ L, 2025/2392, 1.12.2025) | https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/eng | Retrieved via `http://publications.europa.eu/resource/celex/32025R2392`. Adopted under CRA Art 7(4). Enters into force 20th day after publication. |
| **DR 2026/881** | Commission Delegated Regulation (EU) 2026/881 of 11 December 2025 on terms and conditions for cybersecurity-related grounds for delaying dissemination of notifications (OJ L, 2026/881, 20.4.2026) | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32026R0881 | Retrieved via `http://publications.europa.eu/resource/celex/32026R0881`. Adopted under CRA Art 14(9); concerns CSIRT behaviour under Art 16(2), not manufacturer report content. |
| **EC-IMPL** | Commission, "Cyber Resilience Act – Implementation" factpage | https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation | Fetched. |
| **EC-GUID** | Commission guidance C(2026) 5252 + Annex, published 27 July 2026 (non-binding) | https://digital-strategy.ec.europa.eu/en/library/commission-publishes-new-guidance-support-timely-cyber-resilience-act-implementation | Landing page fetched; guidance PDF content itself not reviewed. |
| **EC-REP** | Commission, "Cyber Resilience Act – Reporting obligations" (page last updated 11 Sep 2026) | https://digital-strategy.ec.europa.eu/en/policies/cra-reporting | Fetched (on 2026-09-28 it returned 429; succeeded 2026-10-01). |
| **EC-STD** | Commission, "Cyber Resilience Act – Standardisation" (last updated 31 Jul 2026) | https://digital-strategy.ec.europa.eu/en/policies/cra-standardisation | Fetched. |
| **EC-POL** | Commission CRA policy page | https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act | Used 2026-09-28 for dates; dates re-verified against CRA Art 71. |
| **ENISA-NEWS** | ENISA, "The CRA Single Reporting Platform is launched" | https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched | Fetched. |
| **ENISA-FAQ** | ENISA, CRA SRP Frequently Asked Questions | https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions | Fetched. |
| **ENISA-SRP** | ENISA SRP overview; official portal | https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp ; https://portal.cra-srp.enisa.europa.eu/ | Overview consulted 2026-09-28; portal not logged into. |

## 1. Key definitions (CRA Art 3)

| Term | Ref | Paraphrase |
| --- | --- | --- |
| Product with digital elements | Art 3(1) | Software or hardware product and its remote data processing solutions, including separately marketed software/hardware components. |
| Remote data processing | Art 3(2) | Processing at a distance whose software is designed/developed by or under the responsibility of the manufacturer, and without which the product could not perform one of its functions. |
| Manufacturer | Art 3(13) | Person who develops/manufactures (or has designed/developed/manufactured) products with digital elements and markets them under its name or trademark, paid, monetised or free. |
| Support period | Art 3(20) | Period during which the manufacturer must ensure vulnerabilities are handled effectively per Annex I Part II. |
| Substantial modification | Art 3(30) | Post-market change that affects compliance with Annex I Part I, or that modifies the intended purpose for which the product was assessed. |
| Software bill of materials | Art 3(39) | Formal record of details and supply-chain relationships of components in the product's software elements. |
| Vulnerability / exploitable vulnerability | Art 3(40)-(41) | Weakness exploitable by a cyber threat / one with potential for effective use by an adversary under practical operational conditions. |
| Actively exploited vulnerability | Art 3(42) | Vulnerability with reliable evidence that a malicious actor exploited it in a system without the owner's permission. |
| Incident having an impact on the security of the product | Art 3(44) | Incident that negatively affects, or could affect, the product's ability to protect availability, authenticity, integrity or confidentiality of data or functions. |
| **Severe** incident | Art 14(5) (not an Art 3 definition) | Such an incident is severe where it (a) affects or could affect protection of availability/authenticity/integrity/confidentiality of *sensitive or important* data or functions, or (b) has led or could lead to introduction/execution of malicious code in the product or in a user's network and information systems. |

## 2. Scope and exclusions (Art 2; recitals 11–12)

- Art 2(1): applies to products with digital elements made available on the market whose intended purpose or reasonably foreseeable use includes a direct or indirect logical or physical data connection to a device or network.
- Art 2(2): excluded where Regulations (EU) 2017/745 (medical devices), 2017/746 (IVD) or 2019/2144 (vehicle type-approval) apply. Art 2(3): products certified under Regulation (EU) 2018/1139 (aviation). Art 2(4): marine equipment under Directive 2014/90/EU.
- Art 2(5): application may be limited/excluded by delegated act where sectoral rules give same or higher protection. Art 2(6): identical spare parts. Art 2(7): products developed/modified exclusively for national security or defence, or designed to process classified information. Art 2(8): no disclosure contrary to essential national security interests.
- Recital 11: remote data processing is in scope only insofar as necessary for the product to perform its functions (e.g., a manufacturer-developed API/database a mobile app needs). It does not entail measures for the manufacturer's network and information systems as a whole.
- Recital 12: cloud solutions are remote data processing only if they meet the definition; websites not supporting product functionality and cloud services developed outside the manufacturer's responsibility are out of scope; SaaS/PaaS/IaaS as such are addressed by NIS2 (Directive (EU) 2022/2555).
- Art 4(3): unfinished software may be made available for a limited testing period with a visible non-compliance sign.
- Art 69(2): products placed on the market before 11 Dec 2027 are subject to the CRA only if substantially modified from that date; **Art 69(3): Art 14 reporting nevertheless applies to all in-scope products placed on the market before 11 Dec 2027.**
- Relaseal position: no blanket "all SaaS is covered" claim. Scope of remote data processing is also addressed in EC-GUID (content not reviewed here).

## 3. Manufacturer obligations (Art 13) — key paragraphs

- 13(1): product designed, developed and produced per Annex I Part I.
- 13(2): undertake a cybersecurity risk assessment and take its outcome into account in planning, design, development, production, delivery and maintenance.
- 13(3): risk assessment documented and updated as appropriate during the support period; covers intended purpose, reasonably foreseeable use, conditions of use (operational environment, assets), expected time in use; states whether/how each Annex I Part I(2) requirement applies and is implemented, and how Part I(1) and Part II are applied.
- 13(4): risk assessment included in the technical documentation (Art 31, Annex VII); non-applicable essential requirements need a clear justification there.
- 13(5): due diligence when integrating third-party components (including non-commercial FOSS) so they do not compromise security.
- 13(6): on finding a vulnerability in an integrated component, report it to the component's maintainer and remediate per Annex I Part II; share fixes (code/docs) where appropriate, machine-readable where appropriate.
- 13(7): systematically document relevant cybersecurity aspects, including known vulnerabilities and third-party information; update risk assessment where applicable.
- 13(8): handle vulnerabilities effectively for the support period. Support period reflects expected use time (reasonable user expectations, nature/intended purpose, relevant Union law; may consider comparable products, operating environment, third-party component support, ADCO/Commission guidance). **At least five years; if expected use is less than five years, it corresponds to the expected use time.** Information used to set it goes into technical documentation. Must have CVD policies/procedures (Annex I Part II(5)).
- 13(9): each security update made available during the support period stays available **for at least 10 years after issue or the remainder of the support period, whichever is longer**.
- 13(10): for substantially modified successive software versions, Part II(2) may be ensured only for the latest version if users get it free and without extra environment costs. 13(11): optional public archives of historical versions, with clear unsupported-risk information.
- 13(12): draw up technical documentation, carry out conformity assessment (Art 32), then EU DoC (Art 28) and CE marking (Art 30).
- 13(13): keep technical documentation and EU DoC available to market surveillance authorities **for at least 10 years after placing on the market or for the support period, whichever is longer**.
- 13(15)-(17): identification (type/batch/serial), manufacturer contact details, single point of contact for users (not limited to automated tools).
- 13(18): Annex II information with the product; kept available 10 years or support period, whichever longer.
- 13(19): support-period end date (at least month and year) clearly specified at purchase; end-of-support notification where technically feasible.
- 13(20): copy of full or simplified EU DoC with the product. 13(21): corrective action/withdrawal/recall on non-conformity. 13(22): provide documentation to market surveillance authority on reasoned request. 13(23): inform authorities and users before ceasing operations.
- 13(24): Commission **may** specify SBOM format and elements by implementing act. As of 2026-10-01 no such act is listed on EC-IMPL (absence on that page, not a confirmed negative).
- 13(25): market surveillance authorities may request SBOMs for ADCO dependency assessments.

## 4. Article 14 reporting (and Arts 15–16)

Applies from 11 Sep 2026 (Art 71(2)), including to products placed on the market before 11 Dec 2027 (Art 69(3)).

**Actively exploited vulnerability** (Art 14(1)-(2)): notify simultaneously to the CSIRT designated as coordinator and ENISA, via the Single Reporting Platform (SRP).
- **Early warning — 14(2)(a)**: without undue delay, within **24h** of awareness; indicate, where applicable, Member States where the manufacturer knows the product was made available.
- **Vulnerability notification — 14(2)(b)**: unless already provided, within **72h** of awareness; general information as available on: the product concerned; general nature of the exploit and of the vulnerability; corrective or mitigating measures taken; corrective or mitigating measures users can take; where applicable, how sensitive the manufacturer considers the information.
- **Final report — 14(2)(c)**: unless already provided, **no later than 14 days after a corrective or mitigating measure is available**; at least: (i) description of the vulnerability incl. severity and impact; (ii) where available, information on any malicious actor exploiting it; (iii) details of the security update or other corrective measures made available.

**Severe incident having an impact on the security of the product** (Art 14(3)-(4)): same simultaneous CSIRT + ENISA notification via SRP.
- **Early warning — 14(4)(a)**: within **24h** of awareness; at least whether the incident is suspected of being caused by unlawful or malicious acts; where applicable, Member States where the product was made available.
- **Incident notification — 14(4)(b)**: unless already provided, within **72h** of awareness; general information where available on: nature of the incident; initial assessment; corrective or mitigating measures taken; measures users can take; where applicable, sensitivity of the information.
- **Final report — 14(4)(c)**: unless already provided, **within one month after submission of the incident notification**; at least: (i) detailed description incl. severity and impact; (ii) type of threat or root cause likely to have triggered it; (iii) applied and ongoing mitigation measures.

Other provisions:
- 14(5): severity criteria (see section 1).
- 14(6): the receiving CSIRT may request an **intermediate report** on relevant status updates. (Correction vs. previous register: the CRA text contains no separate "ongoing incident" final-report exception; the earlier citation of 14(5) for that was wrong.)
- 14(7): submit via the SRP end-point of the coordinator CSIRT of the Member State of main establishment (where cybersecurity decisions are predominantly taken; else largest EU headcount). No EU establishment: cascade by authorised representative, importer, distributor, then most users.
- 14(8): after awareness, inform impacted users (and where appropriate all users) of the vulnerability/incident and, where necessary, mitigation/corrective measures, **where appropriate in a structured, machine-readable format that is easily automatically processable**; CSIRTs may inform users if the manufacturer fails to do so timely.
- 14(9): delegated act on delaying dissemination → adopted as **DR 2026/881**.
- 14(10): Commission **may** specify notification format/procedures by implementing act. No such act is listed on EC-IMPL as of 2026-10-01.
- Art 15: voluntary reporting of vulnerabilities, cyber threats, incidents and near misses to a coordinator CSIRT or ENISA.
- Art 16: ENISA establishes and operates the SRP; Member States and ENISA have their own electronic notification end-points; 16(2) dissemination and exceptional delay rules.
- Art 24(3): open-source software stewards subject to parts of Art 14; EC-REP states this applies from 11 Dec 2027.
- Art 64(10)(a): micro/small enterprises are not fined for missing the 24h early-warning deadlines (14(2)(a), 14(4)(a)).

## 5. Annex I — Essential cybersecurity requirements

Part I — properties of products:
- **Annex I Part I(1)**: appropriate level of cybersecurity based on the risks.
- **Annex I Part I(2)**: on the basis of the Art 13(2) risk assessment and where applicable, products shall:
  - (a) be placed without known exploitable vulnerabilities;
  - (b) secure-by-default configuration (tailor-made B2B exception), with reset to original state;
  - (c) vulnerabilities addressable by security updates, incl. automatic updates by default with opt-out, update notifications, temporary postponement;
  - (d) protection from unauthorised access (authentication, identity/access management) and reporting of possible unauthorised access;
  - (e) confidentiality of stored/transmitted/processed data (e.g., state-of-the-art encryption at rest and in transit);
  - (f) integrity of data, commands, programs and configuration against unauthorised manipulation; report corruptions;
  - (g) data minimisation;
  - (h) availability of essential and basic functions, also after an incident, incl. DoS resilience/mitigation;
  - (i) minimise negative impact on availability of services of other devices or networks;
  - (j) limit attack surfaces, including external interfaces;
  - (k) reduce incident impact via exploitation mitigation mechanisms and techniques;
  - (l) security-related information by recording/monitoring relevant internal activity (access to/modification of data, services, functions), with user opt-out;
  - (m) secure, easy, permanent removal of all data and settings; secure transfer where data can be transferred.

Part II — vulnerability handling (manufacturers shall):
- **(1)** identify and document vulnerabilities and components, incl. an SBOM in a commonly used machine-readable format covering at least top-level dependencies;
- **(2)** address and remediate vulnerabilities without delay in relation to risks, incl. security updates; security updates separate from functionality updates where technically feasible;
- **(3)** effective and regular security tests and reviews;
- **(4)** once an update is available, share and publicly disclose information on fixed vulnerabilities (description, affected product identification, impacts, severity, remediation info); publication may be delayed in duly justified cases until users could patch;
- **(5)** put in place and enforce a coordinated vulnerability disclosure policy;
- **(6)** facilitate sharing of information on potential vulnerabilities in the product and third-party components, incl. a contact address for reporting;
- **(7)** mechanisms to securely distribute updates so vulnerabilities are fixed/mitigated timely, automatically where applicable for security updates;
- **(8)** disseminate available security updates without delay and free of charge (tailor-made B2B exception), with advisory messages incl. actions users may take.

## 6. Annex II — Information and instructions to the user

1. Manufacturer name/trade name/trademark, postal address, email or other digital contact, website where available.
2. Single point of contact for reporting/receiving vulnerability information and where the CVD policy is found.
3. Product name, type and unique identification information.
4. Intended purpose, security environment provided, essential functionalities, security properties.
5. Known or foreseeable circumstances (intended use or reasonably foreseeable misuse) that may lead to significant cybersecurity risks.
6. Where applicable, internet address of the EU declaration of conformity.
7. Type of technical security support and end date of the support period.
8. Detailed instructions (or URL) on: (a) secure commissioning and lifetime use; (b) how changes can affect data security; (c) installing security-relevant updates; (d) secure decommissioning incl. secure data removal; (e) how to turn off automatic security updates default (Annex I Part I(2)(c)); (f) for products intended for integration, information the integrator needs to comply with Annex I and Annex VII.
9. If the manufacturer makes the SBOM available to users, where it can be accessed.

## 7. Annex III (important) and Annex IV (critical) products

- Art 7(1): products whose **core functionality** matches an Annex III category are important products; integrating such a product does not by itself make the host product important. Art 7(2) criteria: critical-to-security functions, or significant risk of adverse effects (e.g., central system functions).
- **Annex III Class I** (19 categories): identity management/privileged access management (incl. readers, biometric); standalone/embedded browsers; password managers; anti-malware; VPN products; network management systems; SIEM; boot managers; PKI and certificate issuance software; physical/virtual network interfaces; operating systems; routers/internet modems/switches; microprocessors with security functions; microcontrollers with security functions; ASICs/FPGAs with security functions; smart home general-purpose virtual assistants; smart home security products (locks, cameras, baby monitors, alarms); connected toys with social-interactive or location-tracking features; personal wearables with health-monitoring purpose (outside MDR/IVDR) or for children.
- **Annex III Class II** (4): hypervisors and container runtime systems; firewalls, intrusion detection/prevention systems; tamper-resistant microprocessors; tamper-resistant microcontrollers.
- **Annex IV critical** (3): hardware devices with security boxes; smart meter gateways and other devices for advanced security purposes incl. secure cryptoprocessing; smartcards or similar devices incl. secure elements.
- Technical descriptions: **IR 2025/2392** (28 Nov 2025, OJ 1.12.2025) adopted under Art 7(4). Article-by-article descriptions in that act not summarised here.
- Art 8(1) delegated act requiring EUCC certification for critical products: EC-IMPL lists an EUCC presumption-of-conformity delegated act as planned for Q4 2026 — **not adopted as of 2026-10-01 per EC-IMPL**. Without it, Annex IV products follow Art 32(3) procedures (Art 8(1)).
- Relaseal assigns no classification to any product.

## 8. Annex VII — Technical documentation (Art 31)

1. General description: (a) intended purpose; (b) software versions affecting compliance with essential requirements; (c) for hardware, photos/illustrations of external features, marking, internal layout; (d) user information and instructions per Annex II.
2. Design, development, production and vulnerability handling: (a) design/development information incl. drawings, schemes and system architecture showing how software components build on/feed into each other; (b) vulnerability handling process specifications incl. **SBOM**, CVD policy, evidence of a vulnerability-reporting contact address, and technical solutions for secure update distribution; (c) production and monitoring processes and their validation.
3. Cybersecurity risk assessment per Art 13, incl. how Annex I Part I requirements apply.
4. Information used to determine the support period (Art 13(8)).
5. List of harmonised standards (OJ-referenced), common specifications (Art 27) or EU cybersecurity certification schemes applied in full or in part; otherwise descriptions of solutions adopted for Annex I Parts I and II and other technical specifications; for partial application, the parts applied.
6. Test reports verifying conformity of the product and vulnerability handling processes with Annex I Parts I and II.
7. Copy of the EU declaration of conformity.
8. Where applicable, the SBOM, further to a reasoned request from a market surveillance authority where necessary to check compliance.

Art 31(2): drawn up before placing on the market and continuously updated where appropriate, at least during the support period.

## 9. Conformity assessment, EU DoC, CE marking

- Art 32(1) procedures: (a) internal control, module A (Annex VIII Part I); (b) EU-type examination, module B (Part II) + conformity to type, module C (Part III); (c) full quality assurance, module H (Part IV); (d) where available and applicable, an EU cybersecurity certification scheme per Art 27(9).
- Art 32(2) Class I: module A only if harmonised standards, common specifications or certification (≥ "substantial") were applied in full; otherwise B+C or H.
- Art 32(3) Class II: B+C, H, or certification scheme at ≥ "substantial".
- Art 32(4) Annex IV: certification per Art 8(1) delegated act, or Art 32(3) procedures where Art 8(1) conditions not met.
- Art 32(5): FOSS in Annex III categories may use any Art 32(1) procedure if technical documentation is made public at placing on the market.
- Art 28 / Annex V EU DoC contents: (1) product identification; (2) manufacturer/authorised representative name and address; (3) sole-responsibility statement; (4) object of the declaration (traceable identification); (5) conformity statement with relevant Union harmonisation legislation; (6) references to harmonised standards/common specifications/certification used; (7) where applicable, notified body name/number, procedure and certificate; (8) additional information, place/date, name/function, signature. Single DoC across multiple Union acts (28(3)); kept updated.
- Annex VI simplified DoC: one-sentence compliance statement naming manufacturer and product type, plus the URL of the full DoC (Art 13(20)).
- Art 30: CE marking affixed before placing on the market; for software, on the EU DoC or the accompanying website (section easily and directly accessible to consumers); followed by notified body ID number where module H is used.

## 10. Application dates (Art 71; Art 69)

- Published OJ 20.11.2024; enters into force on the 20th day after publication (Art 71(1)) → **10 Dec 2024** (date stated by EC-POL; arithmetic consistent).
- **11 Jun 2026**: Chapter IV (Arts 35–51, notification of conformity assessment bodies) applies.
- **11 Sep 2026**: Art 14 applies.
- **11 Dec 2027**: general application.
- 11 Jun 2028: validity end of certain certificates under other harmonisation legislation (Art 69(1)).
- EC-IMPL also lists 11 Dec 2026 as the target for sufficient notified conformity assessment bodies (planning milestone, not a manufacturer obligation).

## 11. ENISA Single Reporting Platform status (as of 2026-10-01)

- ENISA deployed the SRP **initial operating capability on 11 Sep 2026** (ENISA-NEWS); EC-REP states it is operational from that date. Portal: https://portal.cra-srp.enisa.europa.eu/.
- Access requires an **EU Login account with MFA** for the manufacturer's assigned representatives (ENISA-FAQ, FAQ 9).
- **No official submission API**: ENISA-FAQ (FAQ 15) states that no API will be provided at initial release, notifications must be submitted through the platform interface, and an API may be considered in a future phase. Relaseal must not claim or simulate direct SRP submission; it may only prepare drafts/evidence for a human to submit in the portal.
- Platform English-only at launch (ENISA-FAQ, FAQ 24). ENISA publishes a user manual, glossary (field guidance) and terms and conditions (Sep 2026); these were not reviewed in detail.
- No sandbox/test environment found in sources reviewed — UNVERIFIED either way.

## 12. Commission acts, guidance and standards (status as of 2026-10-01)

| Item | Status | Source |
| --- | --- | --- |
| IR 2025/2392 — technical descriptions of Annex III/IV categories (Art 7(4)) | Adopted 28 Nov 2025; OJ 1 Dec 2025 | IR 2025/2392, EC-IMPL |
| DR 2026/881 — grounds for delaying dissemination of notifications (Art 14(9)) | Adopted 11 Dec 2025; OJ 20 Apr 2026 | DR 2026/881, EC-IMPL |
| Commission guidance C(2026) 5252 + Annex | Published 27 Jul 2026; non-binding; covers RDPS/FOSS scope, substantial modification, support periods, reporting (section 9.1), risk assessment, SME examples | EC-GUID, EC-REP |
| Commission CRA FAQs (reporting in section 5) | Referenced by EC-REP; document itself not reviewed — UNVERIFIED content | EC-REP |
| Standardisation request M/606 (41 harmonised standards, horizontal and vertical) | Ongoing; EC-IMPL lists first deliverables Q3 2026 and further deliverables 30 Oct 2027. **No harmonised standard references published in the OJ found** | EC-STD, EC-IMPL |
| Delegated act on EUCC presumption of conformity | Planned Q4 2026 | EC-IMPL |
| Implementing act on SBOM format (Art 13(24)) | Optional power; not listed as adopted | CRA, EC-IMPL |
| Implementing act on notification format (Art 14(10)) | Optional power; not listed as adopted | CRA, EC-IMPL |
| Implementing act on labels/pictograms (Art 30(6)) | Optional power; not listed as adopted | CRA, EC-IMPL |

Exact M/606 date and adoption reference: UNVERIFIED (EC-STD gives "2025").

## 13. Penalties (Art 64) — brief

Member States set penalties. Maximum administrative fines: Annex I and Arts 13–14 non-compliance up to EUR 15m or 2.5% of worldwide annual turnover (higher); listed other obligations (incl. Arts 28, 30(1)-(4), 31(1)-(4), 32(1)-(3)) up to EUR 10m or 2%; incorrect/incomplete/misleading information to authorities up to EUR 5m or 1%. Exemptions in 64(10). Relaseal makes no fines claims in product copy.

## Machine-readable requirement seed

Source URL for every row: CRA = https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng (text verified via Publications Office XHTML, consulted 2026-10-01).

| id | reference | short title | paraphrase | source URL |
| --- | --- | --- | --- | --- |
| CRA-ART13-RA | Art 13(2)-(3) | Cybersecurity risk assessment | Assess cybersecurity risks, apply the outcome across the lifecycle, and document and update the assessment during the support period. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-RA-TD | Art 13(4) | Risk assessment in technical documentation | Include the risk assessment in technical documentation and justify any non-applicable essential requirement. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-DD | Art 13(5) | Third-party component due diligence | Exercise due diligence so integrated third-party components, including FOSS, do not compromise security. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-UPSTREAM | Art 13(6) | Report component vulnerabilities upstream | Report vulnerabilities found in integrated components to their maintainer and share fixes where appropriate. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-DOC | Art 13(7) | Document cybersecurity aspects | Systematically document relevant cybersecurity aspects, including known vulnerabilities and third-party information. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-SP | Art 13(8) | Determine support period | Set a support period reflecting expected use time, at least five years unless expected use is shorter, and record the basis. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-SBOM | Art 13(24); Annex I Part II(1) | SBOM drawn up | Maintain a machine-readable SBOM covering at least top-level dependencies; Commission may specify its format. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-UPD-AVAIL | Art 13(9) | Security updates remain available | Keep each security update available for 10 years after issue or the rest of the support period, whichever is longer. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-RETAIN | Art 13(13) | Retain documentation and DoC | Keep technical documentation and EU DoC for 10 years after placing on the market or the support period, whichever is longer. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-SPOC | Art 13(17) | Single point of contact | Designate an easily identifiable single point of contact for users, including for vulnerability reporting. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART13-EOS | Art 13(19) | Support end date disclosed | State the support period end date (at least month and year) at purchase. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-1 | Annex I Part I(1) | Risk-appropriate cybersecurity level | Design, develop and produce the product to ensure cybersecurity appropriate to the risks. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2A | Annex I Part I(2)(a) | No known exploitable vulnerabilities | Make the product available without known exploitable vulnerabilities. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2B | Annex I Part I(2)(b) | Secure by default configuration | Ship with secure default configuration and the ability to reset to original state. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2C | Annex I Part I(2)(c) | Security updates supported | Allow vulnerabilities to be fixed via updates, with automatic updates by default, opt-out, notification and postponement where applicable. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2D | Annex I Part I(2)(d) | Protection from unauthorised access | Use appropriate access control mechanisms and report possible unauthorised access. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2E | Annex I Part I(2)(e) | Data confidentiality | Protect confidentiality of stored, transmitted or processed data, e.g. by state-of-the-art encryption. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2F | Annex I Part I(2)(f) | Data and code integrity | Protect integrity of data, commands, programs and configuration and report corruptions. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2G | Annex I Part I(2)(g) | Data minimisation | Process only data adequate, relevant and limited to the intended purpose. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2H | Annex I Part I(2)(h) | Availability and DoS resilience | Protect availability of essential functions, including after incidents and against denial of service. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2I | Annex I Part I(2)(i) | Limit impact on other services | Minimise negative impact on the availability of services of other devices or networks. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2J | Annex I Part I(2)(j) | Limit attack surface | Limit attack surfaces, including external interfaces. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2K | Annex I Part I(2)(k) | Exploitation mitigation | Reduce incident impact using appropriate exploitation mitigation mechanisms and techniques. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2L | Annex I Part I(2)(l) | Security logging and monitoring | Record and monitor relevant internal activity, with a user opt-out. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P1-2M | Annex I Part I(2)(m) | Secure data removal and transfer | Let users permanently and securely remove all data and settings and transfer data securely. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-1 | Annex I Part II(1) | Identify components; SBOM | Identify and document vulnerabilities and components, including a machine-readable SBOM of at least top-level dependencies. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-2 | Annex I Part II(2) | Remediate without delay | Address and remediate vulnerabilities without delay, separating security from feature updates where feasible. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-3 | Annex I Part II(3) | Regular security testing | Apply effective and regular security tests and reviews. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-4 | Annex I Part II(4) | Disclose fixed vulnerabilities | After a fix ships, publish vulnerability description, affected products, impact, severity and remediation guidance (delay allowed when justified). | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-5 | Annex I Part II(5) | CVD policy | Put in place and enforce a coordinated vulnerability disclosure policy. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-6 | Annex I Part II(6) | Vulnerability reporting contact | Facilitate vulnerability information sharing, including a reporting contact address. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-7 | Annex I Part II(7) | Secure update distribution | Provide mechanisms to securely distribute timely updates, automatically where applicable. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AI-P2-8 | Annex I Part II(8) | Free updates with advisories | Disseminate security updates without delay, free of charge, with advisory messages for users. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-EW | Art 14(2)(a) | Vulnerability early warning 24h | Early warning of an actively exploited vulnerability within 24 hours of awareness, with Member States where available. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-VN | Art 14(2)(b) | Vulnerability notification 72h | Within 72 hours: product, nature of exploit and vulnerability, measures taken and user measures, sensitivity. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-VFR | Art 14(2)(c) | Vulnerability final report 14 days | Within 14 days of a fix or mitigation: description, severity, impact, malicious actor info, corrective measures. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-IEW | Art 14(4)(a) | Incident early warning 24h | Early warning of a severe incident within 24 hours, stating suspected unlawful or malicious cause and Member States. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-IN | Art 14(4)(b) | Incident notification 72h | Within 72 hours: nature, initial assessment, measures taken and user measures, sensitivity. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-IFR | Art 14(4)(c) | Incident final report one month | Within one month of the incident notification: detailed description, severity, impact, root cause, mitigations. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-INT | Art 14(6) | Intermediate report on request | Provide status updates if the coordinator CSIRT requests an intermediate report. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-ART14-USERS | Art 14(8) | Inform impacted users | Inform impacted users of the vulnerability or incident and mitigations, machine-readable where appropriate. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-1 | Annex VII(1) | General product description | Intended purpose, compliance-relevant software versions, hardware visuals, Annex II user information. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-2 | Annex VII(2) | Design, development, vulnerability handling | Architecture, vulnerability handling specs (SBOM, CVD policy, contact, update distribution), production and monitoring processes. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-3 | Annex VII(3) | Cybersecurity risk assessment | Risk assessment per Art 13 including applicability of Annex I Part I. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-4 | Annex VII(4) | Support period rationale | Information taken into account to determine the support period. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-5 | Annex VII(5) | Standards and solutions applied | Harmonised standards, common specifications or certification schemes applied, or descriptions of alternative solutions. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-6 | Annex VII(6) | Conformity test reports | Reports of tests verifying product and vulnerability-handling conformity with Annex I. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-7 | Annex VII(7) | Copy of EU DoC | A copy of the EU declaration of conformity. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |
| CRA-AVII-8 | Annex VII(8) | SBOM on authority request | Where applicable, the SBOM following a reasoned market surveillance request. | https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng |

## Research notes and limits

- EUR-Lex HTML/ELI endpoints returned empty anti-bot responses on 2026-10-01; OJ text was obtained from the Publications Office (same official OJ XHTML). Commission guidance C(2026) 5252, Commission FAQs, IR 2025/2392 annex details, and ENISA SRP user manual/glossary were not read in full.
- The Commission legislative summary (https://digital-strategy.ec.europa.eu/en/policies/cra-summary) appeared (2026-09-28) to refer to Annex VI for technical documentation in one paragraph; the app uses Annex VII per the regulation.
- Correction vs. 2026-09-28 register: removed the claim of an "ongoing incident progress/final-report exception" under Art 14(5); Art 14(5) defines severity and Art 14(6) provides CSIRT-requested intermediate reports.
- "Severe incident" is defined through Art 14(5), not Art 3.
- The reporting portal's existence is verified from ENISA; no account was accessed and no notification was sent. Availability at every future instant is not guaranteed.
- No classification is assigned to fictional products. No blanket SaaS scope claim, fines claim, compliance score, automatic compliance, certification or endorsement claim is made.
- "Release Passport" and the evidence mapping are product concepts. The regulation does not mandate a document with this name. Evidence coverage percentages are fictional UI examples, not legal assessments.
- "CRA is no longer only a 2027 problem" is editorial framing of the verified earlier reporting date (and Art 69(3)). "Start creating repeatable evidence" is engineering advice, not a statutory deadline.

## Update policy

For each regulatory edit: locate the official source, record the exact article and consultation date here, update shared copy, inspect FAQ and `/cra`, and verify no product capability claim exceeds what is implemented. Re-check EC-IMPL for new implementing/delegated acts (SBOM format, notification format, EUCC) and EC-STD for OJ-referenced harmonised standards.
