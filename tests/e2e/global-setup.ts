import postgres from "postgres";
import { migrate } from "../../scripts/db-migrate";

/** Resets and migrates the disposable E2E database before the suite. */
export default async function globalSetup() {
  const url = process.env.E2E_DATABASE_URL;
  if (!url) return;
  const sql = postgres(url, { max: 1, onnotice: () => {} });
  await sql.unsafe("drop schema if exists relaseal cascade");
  await sql.end();
  await migrate(url, () => {});
}
