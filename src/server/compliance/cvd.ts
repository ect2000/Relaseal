// Coordinated vulnerability disclosure (CVD) policy text and security.txt (RFC 9116).
// CRA Annex I Part II (5)-(6) and Art 13(17): a CVD policy, a contact address for
// reporting vulnerabilities, and a single point of contact. Texts are templates the
// manufacturer reviews before publishing.

export type Lang = "es" | "en";

export interface CvdPolicy {
  contactEmail: string | null;
  contactUrl: string | null;
  encryptionUrl: string | null;
  websiteUrl: string | null;
  languages: string;
  acknowledgeDays: number;
  triageDays: number;
  disclosureDays: number;
  safeHarbor: boolean;
  intakeEnabled: boolean;
  extraTextEs: string;
  extraTextEn: string;
}

export interface CvdSection {
  heading: string;
  body: string[];
}

export function policySections(lang: Lang, org: string, p: CvdPolicy, links: { intake: string | null; advisories: string }): CvdSection[] {
  const es = lang === "es";
  const channels = [
    p.contactEmail ? (es ? `Correo electrónico: ${p.contactEmail}` : `Email: ${p.contactEmail}`) : null,
    links.intake ? (es ? `Formulario: ${links.intake}` : `Form: ${links.intake}`) : null,
    p.contactUrl ? (es ? `Otro canal: ${p.contactUrl}` : `Other channel: ${p.contactUrl}`) : null,
    p.encryptionUrl ? (es ? `Clave pública para cifrar el informe: ${p.encryptionUrl}` : `Public key to encrypt your report: ${p.encryptionUrl}`) : null,
  ].filter((x): x is string => Boolean(x));
  const sections: CvdSection[] = es
    ? [
        {
          heading: "Nuestro compromiso",
          body: [
            `${org} se toma en serio la seguridad de sus productos con elementos digitales. Agradecemos a quien nos informe de una vulnerabilidad y coordinaremos con esa persona su corrección y divulgación, conforme al Reglamento (UE) 2024/2847 (Reglamento de Ciberresiliencia).`,
          ],
        },
        { heading: "Cómo informar de una vulnerabilidad (punto único de contacto)", body: channels.length ? channels : ["Canal pendiente de configurar."] },
        {
          heading: "Qué incluir",
          body: [
            "Producto y versión afectados, descripción de la vulnerabilidad e impacto, pasos para reproducirla o prueba de concepto, y cómo podemos contactarle. Si es posible, indique si la vulnerabilidad se está explotando activamente.",
          ],
        },
        {
          heading: "Qué puede esperar",
          body: [
            `Acuse de recibo en un máximo de ${p.acknowledgeDays} días hábiles.`,
            `Evaluación inicial en un máximo de ${p.triageDays} días hábiles, con la información que podamos compartir sobre los próximos pasos.`,
            `Coordinaremos con usted la publicación. Salvo acuerdo distinto, publicaremos un aviso de seguridad cuando haya una corrección disponible y, como máximo, ${p.disclosureDays} días después del informe.`,
            "Le reconoceremos públicamente en el aviso si lo desea.",
            "Las vulnerabilidades explotadas activamente y los incidentes graves se notifican a través de la Plataforma Única de Notificación de ENISA al CSIRT coordinador (en España, INCIBE-CERT), como exige el artículo 14 del Reglamento.",
          ],
        },
        ...(p.safeHarbor
          ? [
              {
                heading: "Puerto seguro",
                body: [
                  "No emprenderemos acciones legales contra quien investigue y nos informe de buena fe conforme a esta política: sin acceder, modificar ni destruir datos de terceros más allá de lo imprescindible para demostrar la vulnerabilidad, sin degradar el servicio y sin divulgar públicamente antes de la fecha acordada.",
                ],
              },
            ]
          : []),
        { heading: "Avisos de seguridad", body: [`Publicamos los avisos de seguridad (CSAF 2.0) en: ${links.advisories}`] },
      ]
    : [
        {
          heading: "Our commitment",
          body: [
            `${org} takes the security of its products with digital elements seriously. We welcome reports of vulnerabilities and will coordinate fixing and disclosure with the reporter, in line with Regulation (EU) 2024/2847 (Cyber Resilience Act).`,
          ],
        },
        { heading: "How to report a vulnerability (single point of contact)", body: channels.length ? channels : ["Channel not configured yet."] },
        {
          heading: "What to include",
          body: [
            "Affected product and version, a description of the vulnerability and its impact, steps to reproduce or a proof of concept, and how to reach you. If possible, tell us whether it is being actively exploited.",
          ],
        },
        {
          heading: "What to expect",
          body: [
            `Acknowledgement within ${p.acknowledgeDays} business days.`,
            `An initial assessment within ${p.triageDays} business days, with what we can share about next steps.`,
            `We coordinate publication with you. Unless agreed otherwise, we publish a security advisory once a fix is available and no later than ${p.disclosureDays} days after the report.`,
            "We credit you in the advisory if you wish.",
            "Actively exploited vulnerabilities and severe incidents are notified through ENISA's Single Reporting Platform to the coordinating CSIRT, as Article 14 of the Regulation requires.",
          ],
        },
        ...(p.safeHarbor
          ? [
              {
                heading: "Safe harbour",
                body: [
                  "We will not take legal action against anyone who researches and reports in good faith under this policy: no access, modification or destruction of third-party data beyond what is needed to demonstrate the issue, no service degradation, and no public disclosure before the agreed date.",
                ],
              },
            ]
          : []),
        { heading: "Security advisories", body: [`We publish security advisories (CSAF 2.0) at: ${links.advisories}`] },
      ];
  const extra = (es ? p.extraTextEs : p.extraTextEn).trim();
  if (extra) sections.push({ heading: es ? "Información adicional" : "Additional information", body: extra.split(/\n{2,}/) });
  return sections;
}

/** security.txt per RFC 9116, to be served at https://<customer site>/.well-known/security.txt. */
export function securityTxt(p: CvdPolicy, links: { policy: string; intake: string | null; advisories: string; canonical: string | null }, now = new Date()): string {
  const expires = new Date(now.getTime() + 365 * 86_400_000);
  const lines = [
    ...(p.contactEmail ? [`Contact: mailto:${p.contactEmail}`] : []),
    ...(links.intake ? [`Contact: ${links.intake}`] : []),
    ...(p.contactUrl ? [`Contact: ${p.contactUrl}`] : []),
    `Expires: ${expires.toISOString().replace(/\.\d{3}Z$/, "Z")}`,
    ...(p.encryptionUrl ? [`Encryption: ${p.encryptionUrl}`] : []),
    `Preferred-Languages: ${p.languages.replace(/\s+/g, "")}`,
    `Policy: ${links.policy}`,
    `CSAF: ${links.advisories.replace(/\/advisories$/, "")}/csaf/provider-metadata.json`,
    ...(links.canonical ? [`Canonical: ${links.canonical}`] : []),
  ];
  return `# Security contact for vulnerability reports. Generated by Relaseal.\n${lines.join("\n")}\n`;
}

export function hasContact(p: Pick<CvdPolicy, "contactEmail" | "contactUrl" | "intakeEnabled">) {
  return Boolean(p.contactEmail || p.contactUrl || p.intakeEnabled);
}
