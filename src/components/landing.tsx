"use client";
import Link from "next/link";
import {
  ArrowRight,
  GitBranch,
  Box,
  FileCode2,
  ScanLine,
  Braces,
  Layers3,
  Terminal,
  Radio,
  ChevronDown,
  Plus,
} from "lucide-react";
import { Header, Footer, CTA, OfficialLink } from "./ui";
import { Passport, Changes, SBOM, Vulnerability } from "./passport";
import { Incident } from "./incident";
import { milestones, sources, faqs } from "@/lib/cra";
import { analytics } from "@/lib/analytics";
export function Landing() {
  return (
    <>
      <Header />
      <main id="main">
        <section className="hero">
          <div className="container hero-content">
            <div className="hero-copy">
              <div className="eyebrow hero-eyebrow">
                <span className="blue-dot" /> CYBER RESILIENCE ACT
                INFRASTRUCTURE FOR ENGINEERING TEAMS
              </div>
              <h1>
                CRA evidence.
                <br />
                <span>
                  Generated from
                  <br className="desktop-br" /> every release.
                </span>
              </h1>
              <p className="hero-description">
                Turn repositories, builds, SBOMs and security signals into a
                traceable evidence record for every version you ship.
              </p>
              <div className="actions">
                <CTA href="/signup" event="hero_signup_clicked">
                  Generate your first Release Passport
                </CTA>
                <CTA href="/demo" secondary event="hero_demo_clicked">
                  Explore the demo
                </CTA>
              </div>
              <div className="hero-note">
                <span className="small-line" /> Built for software manufacturers
                shipping products in Europe.
              </div>
              <p className="tiny legal-note">
                Technical information only. Not legal advice.
              </p>
            </div>
            <div className="hero-visual">
              <div className="visual-caption">
                <span className="eyebrow">
                  ONE RELEASE. EVERY PIECE OF EVIDENCE.
                </span>
                <span className="tiny">DEMO DATA</span>
              </div>
              <Passport compact />
              <div className="trace-line">
                {["Commit", "Build", "SBOM", "Security", "Evidence"].map(
                  (x, i) => (
                    <span key={x}>
                      {i > 0 && <i />}
                      <b className="trace-node" />
                      {x}
                    </span>
                  ),
                )}
                <span className="trace-final">
                  <Layers3 size={13} /> Passport
                </span>
              </div>
            </div>
          </div>
          <div className="hero-baseline container">
            <span>EVIDENCE INFRASTRUCTURE FOR SOFTWARE RELEASES</span>
            <a href="#product">
              Follow the evidence <ArrowRight size={14} />
            </a>
          </div>
        </section>
        <section className="section container" id="product">
          <div className="split-heading">
            <div>
              <span className="eyebrow">01 / FROM FRAGMENTS TO A RECORD</span>
              <h2>
                The evidence already exists.
                <br />
                <span className="muted">It’s just scattered everywhere.</span>
              </h2>
            </div>
            <p>
              Security and release evidence lives across tools, tickets and
              pipelines. Relaseal is designed to connect it to the exact version
              it belongs to.
            </p>
          </div>
          <div className="evidence-pipeline">
            <div className="pipeline-inputs">
              {[
                [GitBranch, "Git repository"],
                [Terminal, "CI/CD"],
                [FileCode2, "SBOM"],
                [ScanLine, "Security scanners"],
                [Braces, "Dependencies"],
                [Box, "Issue tracker"],
                [Radio, "Risk & incident data"],
              ].map(([Icon, label]) => {
                const I = Icon as typeof Box;
                return (
                  <span key={String(label)}>
                    <I size={17} />
                    {String(label)}
                  </span>
                );
              })}
            </div>
            <div className="pipeline-connector" />
            <div className="pipeline-brand">
              <Layers3 />
              <strong>Relaseal</strong>
            </div>
            <div className="pipeline-connector" />
            <div className="pipeline-result">
              <FileCode2 size={22} />
              <div>
                <strong>Release Passport</strong>
                <small>One version. One evidence record.</small>
              </div>
              <ArrowRight size={18} />
            </div>
          </div>
          <div className="steps">
            {[
              [
                "01",
                "Connect your engineering workflow",
                "Connect GitHub, GitLab, Bitbucket (Cloud and Data Center), Azure DevOps or Gitea/Forgejo — cloud or self-managed — or push releases, SBOMs, scanner reports and signatures from any CI with ready-made templates.",
              ],
              [
                "02",
                "Collect release evidence",
                "Commit and build metadata, dependencies, findings, tests and risk decisions.",
              ],
              [
                "03",
                "Generate the Release Passport",
                "A traceable technical evidence record attached to the exact release.",
              ],
            ].map(([n, t, d]) => (
              <article key={n}>
                <span className="step-number">{n}</span>
                <h3>{t}</h3>
                <p>{d}</p>
              </article>
            ))}
          </div>
        </section>
        <section className="section passport-section" id="passport">
          <div className="container">
            <div className="section-heading">
              <span className="eyebrow">02 / THE RELEASE PASSPORT</span>
              <h2>Every release gets a passport.</h2>
              <p>One version. One traceable evidence record.</p>
            </div>
            <Passport />
            <div className="below-caption">
              <span>Explore the tabs. Every record is tied to a version.</span>
              <Link href="/demo">
                Open the full demo <ArrowRight size={14} />
              </Link>
            </div>
            <div className="two-column feature-detail">
              <div>
                <span className="eyebrow">
                  CONTEXT THAT SURVIVES THE RELEASE
                </span>
                <h2>
                  Know exactly
                  <br />
                  what changed.
                </h2>
                <p>
                  A dependency added. A vulnerability resolved. A decision
                  recorded. Keep the context between releases, alongside the
                  evidence.
                </p>
              </div>
              <div className="sub-panel">
                <Changes />
              </div>
            </div>
            <div className="two-column equal">
              <div className="sub-panel">
                <SBOM />
              </div>
              <div className="sub-panel">
                <Vulnerability />
              </div>
            </div>
          </div>
        </section>
        <section className="section container" id="cra">
          <div className="split-heading">
            <div>
              <span className="eyebrow">03 / WHY NOW</span>
              <h2>
                CRA is no longer
                <br />
                only a 2027 problem.
              </h2>
            </div>
            <p>
              Engineering teams need to start creating repeatable evidence long
              before the final application date.
            </p>
          </div>
          <div className="milestones">
            {milestones.map((m, i) => (
              <article key={m.date} className={i === 1 ? "current" : ""}>
                <span className="milestone-dot" />
                <span className="mono">{m.date}</span>
                <h3>{m.title}</h3>
                <p>{m.text}</p>
                <span className="tiny">{m.state}</span>
              </article>
            ))}
          </div>
          <div className="below-caption">
            <span>
              Exact obligations depend on product scope and classification.
            </span>
            <OfficialLink href={sources.commission}>
              European Commission · Official timeline
            </OfficialLink>
          </div>
          <div className="incident-section">
            <span className="eyebrow">ARTICLE 14 / WORKFLOW PREVIEW</span>
            <h2>
              When something happens,
              <br />
              <span className="muted">
                start with evidence instead of spreadsheets.
              </span>
            </h2>
            <p>
              Bring affected releases, decisions and supporting records into one
              reviewable package.
            </p>
            <Incident />
            <p className="tiny">
              Demo workflow. Relaseal prepares the ENISA Single Reporting Platform fields; you submit them (ENISA offers no API).
            </p>
          </div>
        </section>
        <section className="section soft-section">
          <div className="container">
            <div className="split-heading">
              <div>
                <span className="eyebrow">
                  04 / ENGINEERING DATA, IN CONTEXT
                </span>
                <h2>
                  Turn engineering data
                  <br />
                  into structured evidence.
                </h2>
              </div>
              <p>
                Designed to support CRA readiness through release-by-release
                traceability.
              </p>
            </div>
            <div className="mapping">
              {[
                ["Repository metadata", "Traceable release history"],
                ["SBOM", "Component inventory"],
                ["Security findings", "Vulnerability handling evidence"],
                ["Tests", "Security verification evidence"],
                ["Risk decisions", "Documented engineering reasoning"],
                ["Build metadata", "Reproducible release context"],
                ["Support information", "Lifecycle evidence"],
              ].map(([a, b]) => (
                <div key={a}>
                  <span>{a}</span>
                  <ArrowRight size={16} />
                  <strong>{b}</strong>
                </div>
              ))}
            </div>
            <p className="tiny">
              Example evidence mapping. Exact CRA obligations depend on product
              scope and classification.
            </p>
            <div className="comparison">
              <h2>
                Compliance evidence belongs
                <br />
                in the development lifecycle.
              </h2>
              <div className="two-column equal">
                <div>
                  <span className="eyebrow">MANUAL COMPLIANCE</span>
                  {[
                    "Spreadsheets",
                    "Point-in-time evidence collection",
                    "Disconnected from releases",
                    "Audit preparation at the end",
                    "Manual version mapping",
                  ].map((x) => (
                    <p className="comparison-row muted" key={x}>
                      <span>−</span>
                      {x}
                    </p>
                  ))}
                </div>
                <div>
                  <span className="eyebrow accent">
                    THE RELASEAL APPROACH
                  </span>
                  {[
                    "Continuous evidence collection",
                    "Linked to exact releases",
                    "Integrated with engineering workflows",
                    "Release-by-release traceability",
                    "Evidence ready when needed",
                  ].map((x) => (
                    <p className="comparison-row" key={x}>
                      <span className="accent">↗</span>
                      {x}
                    </p>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>
        <section className="section container">
          <div className="section-heading">
            <span className="eyebrow">BUILT FOR THE PEOPLE WHO SHIP</span>
            <h2>Designed for software manufacturers.</h2>
          </div>
          <div className="categories">
            {[
              "Desktop Software",
              "Self-hosted Software",
              "Mobile Apps",
              "Commercial SDKs",
              "Developer Tools",
              "Browser Extensions",
              "IoT & Connected Products",
              "Firmware",
              "Security Products",
            ].map((x) => (
              <span key={x}>
                <Box size={16} />
                {x}
              </span>
            ))}
          </div>
          <p className="tiny centered">
            CRA applicability depends on the product and how it is made
            available on the EU market.
          </p>
          <div className="scanner">
            <div>
              <span className="eyebrow">PRODUCT SCANNER — PRIVATE PILOT</span>
              <h3>Is your product likely affected by CRA?</h3>
              <p>
                Request early access. No automated analysis is available yet.
              </p>
            </div>
            <form
              action="/pilot"
              onSubmit={() => analytics.track("scanner_interest_clicked")}
            >
              <input
                aria-label="Product URL"
                name="product_url"
                type="url"
                placeholder="https://your-product.com"
                required
                maxLength={2048}
              />
              <input type="hidden" name="source" value="scanner" />
              <button className="button" type="submit">
                Check product <ArrowRight size={15} />
              </button>
            </form>
          </div>
        </section>
        <section className="section pilot-band" id="pilot">
          <div className="container two-column">
            <div>
              <span className="eyebrow">FOUNDING CUSTOMER PROGRAMME</span>
              <h2>
                Help shape the evidence
                <br />
                layer for software.
              </h2>
              <p>
                We’re working with a small number of software manufacturers to
                shape the first version of Relaseal.
              </p>
              <p>
                Ideal for teams shipping software or connected products in
                Europe.
              </p>
              <CTA>Join the founding pilot</CTA>
              <p className="tiny">
                Private pilot pricing · Early customers receive founding
                pricing.
              </p>
            </div>
            <div className="pilot-includes">
              <span className="eyebrow">WHAT WE’LL EXPLORE TOGETHER</span>
              {[
                "Product mapping",
                "Initial release evidence baseline",
                "Sample Release Passport",
                "SBOM workflow review",
                "CRA evidence gap mapping",
                "Article 14 workflow preparation",
              ].map((x) => (
                <div key={x}>
                  <Plus size={16} />
                  {x}
                </div>
              ))}
            </div>
          </div>
        </section>
        <section className="section container faq-section" id="faq">
          <div>
            <span className="eyebrow">A FEW THINGS TO KNOW</span>
            <h2>
              Good questions.
              <br />
              Clear answers.
            </h2>
            <p>Need the regulatory detail?</p>
            <Link className="text-link" href="/cra">
              Read our CRA guide <ArrowRight size={14} />
            </Link>
          </div>
          <div>
            {faqs.map(([q, a]) => (
              <details
                key={q}
                onToggle={(e) => {
                  if (e.currentTarget.open)
                    analytics.track("faq_opened", { question: q });
                }}
              >
                <summary>
                  {q}
                  <ChevronDown size={16} />
                </summary>
                <p>{a}</p>
                {/Cyber Resilience|When does|types of products|SaaS/.test(
                  q,
                ) && (
                  <OfficialLink href={sources.law}>
                    Official regulation
                  </OfficialLink>
                )}
              </details>
            ))}
          </div>
        </section>
        <div className="closing container">
          <Layers3 size={27} />
          <h2>Evidence for every release.</h2>
          <CTA />
          <p className="tiny">
            This information is technical guidance and does not constitute legal
            advice.
          </p>
        </div>
      </main>
      <Footer />
    </>
  );
}
