// Applies db/migrations/*.sql in order, once each, inside a transaction per file.
// Usage: DATABASE_URL=... npx tsx scripts/db-migrate.ts
import { readdir, readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import path from "node:path";
import postgres from "postgres";

export async function migrate(url: string, log = console.log) {
  const sql = postgres(url, { max: 1, onnotice: () => {} });
  try {
    await sql.unsafe(`create schema if not exists relaseal;
      create table if not exists relaseal.schema_migrations (
        name text primary key, checksum text not null, applied_at timestamptz not null default now())`);
    const dir = path.join(process.cwd(), "db", "migrations");
    const files = (await readdir(dir)).filter((f) => f.endsWith(".sql")).sort();
    const applied = new Map(
      (await sql`select name, checksum from relaseal.schema_migrations`).map((r) => [
        r.name as string,
        r.checksum as string,
      ]),
    );
    for (const file of files) {
      // Normalise line endings so Windows checkouts produce the same checksum.
      const body = (await readFile(path.join(dir, file), "utf8")).replace(/\r\n/g, "\n");
      const checksum = createHash("sha256").update(body).digest("hex");
      const prior = applied.get(file);
      if (prior) {
        if (prior !== checksum) throw new Error(`Migration ${file} was modified after being applied`);
        continue;
      }
      await sql.begin(async (tx) => {
        await tx.unsafe(body);
        await tx`insert into relaseal.schema_migrations (name, checksum) values (${file}, ${checksum})`;
      });
      log(`applied ${file}`);
    }
  } finally {
    await sql.end();
  }
}

if (process.argv[1] && /db-migrate/.test(process.argv[1])) {
  const url = process.env.DATABASE_URL;
  if (!url) {
    console.error("DATABASE_URL is required");
    process.exit(1);
  }
  migrate(url).catch((e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  });
}
