import "server-only";
import postgres from "postgres";
import { drizzle } from "drizzle-orm/postgres-js";
import { sql } from "drizzle-orm";
import * as schema from "./schema";
import { env } from "../env";

function create(url: string) {
  // prepare:false keeps us compatible with transaction-mode poolers (Supabase :6543).
  const client = postgres(url, { max: Number(process.env.DATABASE_POOL_MAX ?? 5), prepare: false, onnotice: () => {} });
  return drizzle(client, { schema });
}
export type Db = ReturnType<typeof create>;
export type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];

const g = globalThis as unknown as { __relasealDb?: Db };

/** Owner connection. Only for identity, cross-tenant routing (webhooks, job claiming) and migrations. */
export function systemDb(): Db {
  if (!g.__relasealDb) {
    const url = env().DATABASE_URL;
    if (!url) throw new Error("DATABASE_URL is not configured");
    g.__relasealDb = create(url);
  }
  return g.__relasealDb;
}

/**
 * Runs fn in a transaction as relaseal_app with app.org_id set. Every tenant table is
 * protected by RLS on that setting, so a query that forgets its organization filter
 * still cannot read or write another tenant's rows.
 */
export async function withOrg<T>(orgId: string, fn: (tx: Tx) => Promise<T>): Promise<T> {
  if (!/^[0-9a-f-]{36}$/i.test(orgId)) throw new Error("Invalid organization id");
  return systemDb().transaction(async (tx) => {
    await tx.execute(sql`set local role relaseal_app`);
    await tx.execute(sql`select set_config('app.org_id', ${orgId}, true)`);
    return fn(tx);
  });
}
