"use client";
import { useState } from "react";
import { ArrowRight } from "lucide-react";
import { Modal, OfficialLink } from "./ui";
import { sources } from "@/lib/cra";
import { vulnerability } from "@/lib/demo-data";
export function Incident() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <div className="incident-flow">
        {[
          "Awareness",
          "Triage",
          "Early warning",
          "Notification package",
          "Mitigation",
          "Resolution",
        ].map((x, i) => (
          <div key={x}>
            <span className={i < 2 ? "step-dot done" : "step-dot"}>
              {i < 2 ? "✓" : `0${i + 1}`}
            </span>
            <strong>{x}</strong>
            <small>{i < 2 ? "Recorded" : "Pending · demo"}</small>
          </div>
        ))}
      </div>
      <button className="button secondary" onClick={() => setOpen(true)}>
        Prepare reporting package <ArrowRight size={15} />
      </button>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Reporting package"
      >
        <p className="muted">
          An illustrative review package. Nothing is submitted to ENISA.
        </p>
        <div className="detail-grid">
          {[
            ["Affected products", "Northstar Agent"],
            ["Affected versions", vulnerability.versions.join(", ")],
            ["Timeline", "21 Sep 2026 · 10:00 UTC awareness"],
            ["Vulnerability", vulnerability.id],
            ["Risk assessment", "Potential product impact under review"],
            ["Mitigation", vulnerability.mitigation],
            ["Evidence", "SBOM, scanner finding, engineering ticket"],
            ["Reviewer", "Demo security team"],
            ["Approval status", "Draft — pending review"],
          ].map(([k, v]) => (
            <div key={k}>
              <span>{k}</span>
              <strong>{v}</strong>
            </div>
          ))}
        </div>
        <p className="tiny">
          Article 14: early warning within 24 hours and notification within 72
          hours of awareness, without undue delay. Final reports differ by
          report type. See the official guidance for conditions and required
          content.
        </p>
        <OfficialLink href={sources.reporting}>
          Reporting requirements
        </OfficialLink>
        <br />
        <OfficialLink href={sources.portal}>
          Open ENISA reporting portal
        </OfficialLink>
      </Modal>
    </>
  );
}
