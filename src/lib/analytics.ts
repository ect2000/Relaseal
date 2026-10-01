"use client";
import { track } from "@vercel/analytics";
export type AnalyticsEvent =
  | "hero_pilot_clicked"
  | "hero_signup_clicked"
  | "hero_demo_clicked"
  | "demo_opened"
  | "demo_release_opened"
  | "pilot_form_started"
  | "pilot_form_submitted"
  | "scanner_interest_clicked"
  | "official_source_clicked"
  | "faq_opened";
export interface AnalyticsProvider {
  track: (
    event: AnalyticsEvent,
    properties?: Record<string, string | number | boolean>,
  ) => void;
}
export const analytics: AnalyticsProvider = {
  track(event, properties) {
    try {
      track(event, properties);
    } catch {
      /* Analytics never blocks the product. */
    }
    try {
      const key = process.env.NEXT_PUBLIC_POSTHOG_KEY;
      if (
        typeof window !== "undefined" &&
        key &&
        localStorage.getItem("relaseal-analytics-consent") === "granted"
      ) {
        const host =
          process.env.NEXT_PUBLIC_POSTHOG_HOST || "https://eu.i.posthog.com";
        if (!/^https:\/\/(eu|us)\.i\.posthog\.com$/.test(host)) return;
        void fetch(`${host}/capture/`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            api_key: key,
            event,
            properties: {
              ...properties,
              distinct_id:
                sessionStorage.getItem("relaseal-anon") || "anonymous",
              $process_person_profile: false,
            },
          }),
        }).catch(() => {});
      }
    } catch {
      /* Storage may be unavailable in privacy-restricted browsers. */
    }
  },
};
