// Interface language for server components: the user's choice (cookie, mirrored from
// users.locale at sign-in), else the browser's Accept-Language. Default English.
import "server-only";
import { cache } from "react";
import { cookies, headers } from "next/headers";
import { translate, type Locale } from "@/lib/i18n";

export const LOCALE_COOKIE = "rs_lang";

export const getLocale = cache(async (): Promise<Locale> => {
  const c = (await cookies()).get(LOCALE_COOKIE)?.value;
  if (c === "es" || c === "en") return c;
  const accept = (await headers()).get("accept-language") ?? "";
  return /^\s*es\b/i.test(accept) ? "es" : "en";
});

/** `const t = await getT();` then `t("Settings")` or `t("{n} new", { n })`. */
export async function getT() {
  const locale = await getLocale();
  return (key: string, vars?: Record<string, string | number>) => translate(locale, key, vars);
}
