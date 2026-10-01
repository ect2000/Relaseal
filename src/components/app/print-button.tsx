"use client";
import { Printer } from "lucide-react";

export function PrintButton() {
  return (
    <button type="button" className="rs-btn sm" onClick={() => window.print()}>
      <Printer size={13} /> Print / save as PDF
    </button>
  );
}
