import "server-only";
import { createHash } from "node:crypto";
const buckets = new Map<string, { count: number; until: number }>();
export async function allowSubmission(ip: string): Promise<boolean> {
  const key = createHash("sha256")
    .update(`${new Date().toISOString().slice(0, 10)}:${ip}`)
    .digest("hex");
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL,
    secret = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (url && secret) {
    const u = new URL(url);
    if (u.protocol !== "https:" || !u.hostname.endsWith(".supabase.co"))
      throw new Error("Invalid storage configuration");
    const r = await fetch(`${u.origin}/rest/v1/rpc/consume_lead_quota`, {
      method: "POST",
      headers: {
        apikey: secret,
        Authorization: `Bearer ${secret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ bucket_key: key }),
      signal: AbortSignal.timeout(10000),
      cache: "no-store",
    });
    if (!r.ok) throw new Error("Rate limiter unavailable");
    return (await r.json()) === true;
  }
  const now = Date.now();
  for (const [k, v] of buckets) if (v.until < now) buckets.delete(k);
  if (buckets.size > 10000) return false;
  const bucket = buckets.get(key);
  if (!bucket) {
    buckets.set(key, { count: 1, until: now + 3600000 });
    return true;
  }
  bucket.count++;
  return bucket.count <= 5;
}
