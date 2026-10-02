export const sources = {
  law: "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32024R2847",
  commission:
    "https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act",
  reporting: "https://digital-strategy.ec.europa.eu/en/policies/cra-reporting",
  enisa:
    "https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp",
  portal: "https://portal.cra-srp.enisa.europa.eu/",
};
export const milestones = [
  {
    date: "10 DEC 2024",
    title: "Entered into force",
    text: "A common framework for product cybersecurity.",
    state: "Established",
  },
  {
    date: "11 SEP 2026",
    title: "Reporting obligations apply",
    text: "Actively exploited vulnerabilities and severe incidents.",
    state: "Now applicable",
  },
  {
    date: "11 DEC 2027",
    title: "General application",
    text: "The main CRA requirements become applicable.",
    state: "Next milestone",
  },
];
export const faqs = [
  [
    "What is the Cyber Resilience Act?",
    "Regulation (EU) 2024/2847 establishes cybersecurity requirements for products with digital elements made available on the EU market. It covers product security and vulnerability handling.",
  ],
  [
    "When does CRA apply?",
    "The CRA entered into force on 10 December 2024. Article 14 reporting obligations apply from 11 September 2026. General application begins on 11 December 2027; some provisions apply earlier.",
  ],
  [
    "What types of products are covered?",
    "The scope includes software and hardware products with digital elements, subject to the scope conditions and exclusions in Article 2. Exact obligations depend on product scope and classification.",
  ],
  [
    "Does CRA apply to SaaS?",
    "SaaS is not automatically in scope. The CRA can cover remote data processing solutions designed by or under the responsibility of the manufacturer where their absence would prevent the product from performing one of its functions. Assess the specific product and its architecture.",
  ],
  [
    "What is a Release Passport?",
    'Relaseal’s technical evidence record for one software version: tag and commit, CI runs, artifact digests, SBOM, vulnerability findings with recorded decisions, risk review and approval — bound together by a verifiable digest. It is not an official regulatory document or certification. Explore a fictional example in the demo.',
  ],
  [
    "Does Relaseal replace vulnerability scanners?",
    'No. Relaseal correlates the components in your SBOMs with public advisories from OSV.dev, imports reports from Trivy, Grype, Snyk and Dependency-Track, and records who decided what about each finding. It works alongside the scanners and SBOM generators you already use.',
  ],
  [
    "Does Relaseal certify CRA compliance?",
    "No. Relaseal supports evidence preparation and CRA readiness. It does not certify compliance or determine your legal obligations.",
  ],
  [
    "Does Relaseal submit reports to ENISA?",
    'No. Relaseal tracks Article 14 deadlines and prepares the Single Reporting Platform fields (in English, as ENISA requires) from your evidence for human approval. You submit them through ENISA’s platform and record the reference in Relaseal; ENISA offers no submission API.',
  ],
  [
    "Will Relaseal integrate with GitHub?",
    'Yes. Public repositories can be connected without credentials; private repositories use a read-only GitHub App. Relaseal captures releases, commits, CI runs, checks, artifact digests and SBOM assets.',
  ],
  [
    "Does it work with GitLab, Bitbucket or Azure DevOps?",
    'Yes. Native connectors cover GitLab (gitlab.com and self-managed), Bitbucket Cloud and Data Center, Azure DevOps, Gitea/Forgejo and GitHub Enterprise Server, through one-click sign-in or a read-only access token that is verified and stored encrypted. Relaseal lists the repositories it can see so you can import them in one click, and webhooks capture each new release.',
  ],
  [
    "Can I send evidence from my CI pipeline?",
    'Yes. A small uploader script with ready-made templates for GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines and Jenkins registers the release and sends the SBOM, artifact digests, container images, scanner reports and Sigstore signatures. Signatures and SLSA provenance are verified, not just stored.',
  ],
  [
    "Which CRA documents does Relaseal help prepare?",
    'A coordinated vulnerability disclosure policy with a public report form and security.txt, CSAF 2.0 security advisories, the EU declaration of conformity (Annex V and the simplified Annex VI, in Spanish and English), the technical file structure of Annex VII and Article 14 notification drafts. Every document is reviewed and approved by your team; Relaseal does not sign or submit on your behalf.',
  ],
  [
    "Can we share evidence with our customers?",
    'Yes. A private link per customer or tender shows the release summary, SBOM, VEX, public advisories and the approved declaration. Links can expire, are revocable and count views.',
  ],
  [
    "Does it support single sign-on?",
    'Yes. OIDC and SAML with Microsoft Entra ID, Okta, Google Workspace, Keycloak and others, limited to email domains you verify, plus SCIM 2.0 provisioning. Findings, risks and incidents can also open issues in Jira or Linear.',
  ],
  [
    "Is Relaseal available in Spanish? Can we host it ourselves?",
    'The interface is available in Spanish and English. Relaseal can run on your own infrastructure with Docker (application, worker and PostgreSQL).',
  ],
];
