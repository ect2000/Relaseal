// Ready-to-paste CI configuration for each platform. Every template runs the same
// uploader script served by Relaseal at /ci/relaseal.sh.

export interface CiTemplate {
  id: string;
  label: string;
  file: string;
  secretHelp: string;
  body: string;
}

const INSTALL = [
  "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin",
  "curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin",
];

export function ciTemplates(input: { url: string; product: string; artifacts?: string }): CiTemplate[] {
  const url = input.url.replace(/\/$/, "");
  const product = input.product || "your-product-slug";
  const artifacts = input.artifacts ?? "dist/*";
  const javaHint = "# Java/Maven: generate the SBOM with `mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` and set RELASEAL_SBOM: target/bom.json";
  return [
    {
      id: "github",
      label: "GitHub Actions",
      file: ".github/workflows/relaseal.yml",
      secretHelp: "Repository → Settings → Secrets and variables → Actions → New secret RELASEAL_TOKEN.",
      body: `name: Relaseal release evidence
on:
  release:
    types: [published]
permissions:
  contents: read
jobs:
  evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Build your artifacts here (or download them from the build job).
      - name: Install syft and trivy
        run: |
          ${INSTALL.join("\n          ")}
      - name: Send release evidence to Relaseal
        env:
          RELASEAL_URL: ${url}
          RELASEAL_TOKEN: \${{ secrets.RELASEAL_TOKEN }}
          RELASEAL_PRODUCT: ${product}
          RELASEAL_ARTIFACTS: "${artifacts}"
          # RELASEAL_IMAGE: ghcr.io/\${{ github.repository }}:\${{ github.ref_name }}
          ${javaHint}
        run: curl -sSfL "$RELASEAL_URL/ci/relaseal.sh" | bash
# Tip: add actions/attest-build-provenance to your build job; Relaseal collects GitHub
# artifact attestations for release assets automatically and verifies them.
`,
    },
    {
      id: "gitlab",
      label: "GitLab CI",
      file: ".gitlab-ci.yml (add the job)",
      secretHelp: "Settings → CI/CD → Variables → add RELASEAL_TOKEN (masked, protected).",
      body: `relaseal:
  stage: deploy
  image: alpine:3.20
  rules:
    - if: $CI_COMMIT_TAG
  variables:
    RELASEAL_URL: ${url}
    RELASEAL_PRODUCT: ${product}
    RELASEAL_ARTIFACTS: "${artifacts}"
    # RELASEAL_IMAGE: $CI_REGISTRY_IMAGE:$CI_COMMIT_TAG
    ${javaHint}
  before_script:
    - apk add --no-cache bash curl git
${INSTALL.map((l) => `    - ${l}`).join("\n")}
  script:
    - curl -sSfL "$RELASEAL_URL/ci/relaseal.sh" | bash
`,
    },
    {
      id: "bitbucket",
      label: "Bitbucket Pipelines",
      file: "bitbucket-pipelines.yml",
      secretHelp: "Repository settings → Repository variables → add RELASEAL_TOKEN (Secured).",
      body: `pipelines:
  tags:
    '*':
      - step:
          name: Release evidence (Relaseal)
          image: alpine:3.20
          script:
            - apk add --no-cache bash curl git
${INSTALL.map((l) => `            - ${l}`).join("\n")}
            - export RELASEAL_URL=${url}
            - export RELASEAL_PRODUCT=${product}
            - export RELASEAL_ARTIFACTS="${artifacts}"
            ${javaHint}
            - curl -sSfL "$RELASEAL_URL/ci/relaseal.sh" | bash
`,
    },
    {
      id: "azure",
      label: "Azure Pipelines",
      file: "azure-pipelines.yml",
      secretHelp: "Pipelines → Library → variable group (or pipeline variable) RELASEAL_TOKEN, marked secret.",
      body: `trigger:
  tags:
    include: ['*']
pool:
  vmImage: ubuntu-latest
steps:
  - checkout: self
  - script: |
      ${INSTALL.map((l) => `sudo sh -c '${l.replace(/'/g, "'\\''")}'`).join("\n      ")}
      curl -sSfL "$RELASEAL_URL/ci/relaseal.sh" | bash
    displayName: Relaseal release evidence
    env:
      RELASEAL_URL: ${url}
      RELASEAL_PRODUCT: ${product}
      RELASEAL_ARTIFACTS: "${artifacts}"
      RELASEAL_TOKEN: $(RELASEAL_TOKEN)
      ${javaHint}
`,
    },
    {
      id: "jenkins",
      label: "Jenkins",
      file: "Jenkinsfile (stage)",
      secretHelp: "Manage Jenkins → Credentials → add a Secret text with id relaseal-token.",
      body: `stage('Relaseal release evidence') {
  when { buildingTag() }
  environment {
    RELASEAL_URL = '${url}'
    RELASEAL_PRODUCT = '${product}'
    RELASEAL_TOKEN = credentials('relaseal-token')
    RELASEAL_ARTIFACTS = 'target/*.jar'
    RELASEAL_SBOM = 'target/bom.json' // mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
  }
  steps {
    sh 'curl -sSfL "$RELASEAL_URL/ci/relaseal.sh" | bash'
  }
}
`,
    },
  ];
}
