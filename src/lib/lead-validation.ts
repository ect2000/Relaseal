import { z } from "zod";
import { productTypes } from "./demo-data";
export const productUrl = z
  .string()
  .trim()
  .max(2048)
  .url()
  .refine((value) => {
    try {
      const u = new URL(value);
      return (
        ["https:", "http:"].includes(u.protocol) &&
        !u.username &&
        !u.password &&
        u.hostname.includes(".") &&
        !["localhost", "127.0.0.1", "0.0.0.0"].includes(u.hostname)
      );
    } catch {
      return false;
    }
  }, "Enter a public HTTP or HTTPS product URL.");
const text = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .refine(
      (v) => !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(v),
      "Unsupported characters.",
    );
export const leadSchema = z.object({
  name: text(120).min(2, "Enter your name."),
  email: z
    .string()
    .trim()
    .email("Enter a valid work email.")
    .max(254)
    .transform((s) => s.toLowerCase()),
  company: text(180).min(2, "Enter your company."),
  product_url: productUrl,
  product_type: z.enum(productTypes as [string, ...string[]]),
  message: text(4000).optional().default(""),
  source: z.enum(["pilot", "scanner"]).default("pilot"),
  utm_source: text(200).optional(),
  utm_medium: text(200).optional(),
  utm_campaign: text(200).optional(),
  utm_content: text(200).optional(),
  referrer: text(2048).optional(),
  website: z.string().max(0, "Unable to submit.").optional(),
  privacy_acknowledged: z.literal(true, {
    error: "Please acknowledge the privacy notice.",
  }),
});
export type Lead = Omit<
  z.infer<typeof leadSchema>,
  "website" | "privacy_acknowledged"
> & { privacy_acknowledged_at: string };
