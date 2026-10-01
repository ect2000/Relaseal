import { pgSchema } from "drizzle-orm/pg-core";

/** All Relaseal tables live in the non-exposed `relaseal` schema. */
export const rs = pgSchema("relaseal");
