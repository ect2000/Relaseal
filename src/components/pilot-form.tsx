"use client";
import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ArrowRight, LoaderCircle } from "lucide-react";
import { productTypes } from "@/lib/demo-data";
import { leadSchema } from "@/lib/lead-validation";
import { analytics } from "@/lib/analytics";
export function PilotForm({
  initialUrl = "",
  source = "pilot",
  available = true,
  development = false,
}: {
  initialUrl?: string;
  source?: "pilot" | "scanner";
  available?: boolean;
  development?: boolean;
}) {
  const [started, setStarted] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  const router = useRouter();
  return (
    <form
      className="pilot-form"
      onFocus={() => {
        if (!started) {
          setStarted(true);
          analytics.track("pilot_form_started", { source });
        }
      }}
      onSubmit={async (e) => {
        e.preventDefault();
        if (lock.current) return;
        lock.current = true;
        setError("");
        const data = Object.fromEntries(new FormData(e.currentTarget));
        let attribution = {};
        try {
          attribution = JSON.parse(
            sessionStorage.getItem("relaseal-attribution") || "{}",
          );
        } catch {}
        const payload = {
          ...attribution,
          ...data,
          privacy_acknowledged: data.privacy_acknowledged === "on",
          source,
        };
        const checked = leadSchema.safeParse(payload);
        if (!checked.success) {
          setError(checked.error.issues[0].message);
          lock.current = false;
          return;
        }
        setBusy(true);
        try {
          const r = await fetch("/api/leads", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(checked.data),
          });
          const result = await r.json();
          if (!r.ok) throw new Error(result.error);
          analytics.track("pilot_form_submitted", { source });
          router.push("/thank-you");
        } catch (err) {
          setError(
            err instanceof Error
              ? err.message
              : "Unable to submit. Please try again.",
          );
        } finally {
          setBusy(false);
          lock.current = false;
        }
      }}
    >
      {development && (
        <p className="form-notice">
          Local development: submissions are stored as test data on this
          computer.
        </p>
      )}
      {!available && (
        <p className="form-notice" role="status">
          Pilot registration is being connected. Submissions are temporarily
          unavailable; no details will be stored.
        </p>
      )}
      <div className="form-grid">
        <label>
          Name
          <input
            name="name"
            autoComplete="name"
            required
            minLength={2}
            maxLength={120}
            placeholder="Alex Morgan"
          />
        </label>
        <label>
          Work email
          <input
            name="email"
            type="email"
            autoComplete="email"
            required
            maxLength={254}
            placeholder="alex@company.com"
          />
        </label>
      </div>
      <label>
        Company
        <input
          name="company"
          autoComplete="organization"
          required
          minLength={2}
          maxLength={180}
          placeholder="Your company"
        />
      </label>
      <label>
        Product URL
        <input
          name="product_url"
          type="url"
          required
          maxLength={2048}
          defaultValue={initialUrl}
          placeholder="https://your-product.com"
        />
      </label>
      <label>
        Product type
        <select name="product_type" required defaultValue="">
          <option value="" disabled>
            Select a product type
          </option>
          {productTypes.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
      </label>
      <label>
        What are you trying to solve? <span className="tiny">Optional</span>
        <textarea
          name="message"
          rows={4}
          maxLength={4000}
          placeholder="Tell us about your release workflow or evidence challenges."
        />
      </label>
      <div className="honeypot" aria-hidden="true">
        <label>
          Website
          <input name="website" tabIndex={-1} autoComplete="off" />
        </label>
      </div>
      <label className="checkbox-label">
        <input type="checkbox" name="privacy_acknowledged" required />
        <span>
          I have read the <Link href="/privacy">privacy notice</Link> and
          understand my details will be used to assess and discuss this pilot
          request.
        </span>
      </label>
      <div role="alert" className="form-error">
        {error}
      </div>
      <button className="button" disabled={busy || !available} type="submit">
        {busy ? (
          <>
            <LoaderCircle size={16} className="spin" />
            Saving your request…
          </>
        ) : (
          <>
            {source === "scanner"
              ? "Request early access"
              : "Request pilot access"}
            <ArrowRight size={16} />
          </>
        )}
      </button>
      <p className="tiny">
        No certification promises. No automated sales emails.
      </p>
    </form>
  );
}
