import "server-only";
import { appendFile, mkdir } from "node:fs/promises";
import path from "node:path";
import type { Lead } from "./lead-validation";
export interface LeadRepository {
  save(lead: Lead): Promise<void>;
}
export class DevLeadRepository implements LeadRepository {
  async save(lead: Lead) {
    const dir = path.join(process.cwd(), ".data");
    await mkdir(dir, { recursive: true });
    await appendFile(
      path.join(dir, "leads.jsonl"),
      JSON.stringify({
        id: crypto.randomUUID(),
        ...lead,
        created_at: new Date().toISOString(),
        test_data: true,
      }) + "\n",
      { mode: 0o600 },
    );
  }
}
export class SupabaseLeadRepository implements LeadRepository {
  constructor(
    private url: string,
    private key: string,
  ) {}
  async save(lead: Lead) {
    const r = await fetch(`${this.url}/rest/v1/leads`, {
      method: "POST",
      headers: {
        apikey: this.key,
        Authorization: `Bearer ${this.key}`,
        "Content-Type": "application/json",
        Prefer: "return=minimal",
      },
      body: JSON.stringify(lead),
      signal: AbortSignal.timeout(10000),
      cache: "no-store",
    });
    if (!r.ok) throw new Error("Lead storage failed");
  }
}
export function leadRepository(): LeadRepository | null {
  // Live collection needs a contact route for the people submitting their data.
  if (
    process.env.VERCEL &&
    (!process.env.LEGAL_OPERATOR_NAME || !process.env.LEGAL_CONTACT_EMAIL)
  )
    return null;
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL,
    key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (url && key) {
    const u = new URL(url);
    if (u.protocol !== "https:" || !u.hostname.endsWith(".supabase.co"))
      throw new Error("Invalid Supabase URL");
    return new SupabaseLeadRepository(u.origin, key);
  }
  if (
    !process.env.VERCEL &&
    (process.env.NODE_ENV === "development" ||
      process.env.ALLOW_DEV_LEADS === "true")
  )
    return new DevLeadRepository();
  return null;
}
