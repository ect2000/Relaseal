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
    "Our proposed technical evidence record for one software version: its commit, build, artifact, dependencies, security findings and engineering decisions. Explore a fictional example in the demo. It is not an official regulatory document or certification.",
  ],
  [
    "Does Relaseal replace vulnerability scanners?",
    "No. Relaseal is designed to associate signals from your existing engineering and security tools with exact releases. Integrations are planned; the current demo uses sample data.",
  ],
  [
    "Does Relaseal certify CRA compliance?",
    "No. Relaseal supports evidence preparation and CRA readiness. It does not certify compliance or determine your legal obligations.",
  ],
  [
    "Does Relaseal submit reports to ENISA?",
    "No. The reporting package is a demo workflow. No reports are sent and no ENISA integration is implemented. Manufacturers use the official Single Reporting Platform.",
  ],
  [
    "Will Relaseal integrate with GitHub?",
    "GitHub and CI/CD integrations are planned. The founding pilot will help us prioritize the workflows that matter to engineering teams.",
  ],
  [
    "Will GitLab be supported?",
    "GitLab is part of the planned integration roadmap. Tell us about your workflow when requesting pilot access.",
  ],
];
