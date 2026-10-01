import "server-only";
import { notFound } from "next/navigation";
import { withOrg } from "@/server/db/client";
import { getProductBySlug } from "@/server/services/products";
import { ServiceError } from "@/server/services/core";
import type { OrgContext } from "@/server/auth/guard";

/** Loads a product of the current organization or renders 404. */
export async function productOr404(ctx: OrgContext, slug: string) {
  try {
    return await withOrg(ctx.org.id, (tx) => getProductBySlug(tx, slug));
  } catch (e) {
    if (e instanceof ServiceError && e.code === "not_found") notFound();
    throw e;
  }
}
