import { redirect } from "next/navigation";
import { LoginPage } from "../auth-pages";
import { productConfigured } from "@/server/env";
import { currentUser } from "@/server/auth/session";

export const metadata = { title: "Sign in", robots: { index: false } };

export default async function Page({ searchParams }: { searchParams: Promise<{ next?: string }> }) {
  if (productConfigured() && (await currentUser())) redirect("/app");
  const { next } = await searchParams;
  return <LoginPage next={typeof next === "string" ? next : undefined} />;
}
