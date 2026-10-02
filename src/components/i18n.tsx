"use client";
import { createContext, useContext } from "react";
import { translate, type Locale } from "@/lib/i18n";

const Ctx = createContext<Locale>("en");

export function I18nProvider({ locale, children }: { locale: Locale; children: React.ReactNode }) {
  return <Ctx.Provider value={locale}>{children}</Ctx.Provider>;
}

/** Client-side counterpart of getT(). */
export function useT() {
  const locale = useContext(Ctx);
  return (key: string, vars?: Record<string, string | number>) => translate(locale, key, vars);
}
