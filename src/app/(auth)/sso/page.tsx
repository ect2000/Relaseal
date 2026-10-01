import { SsoPage } from "../auth-pages";

export const metadata = { title: "Single sign-on", robots: { index: false } };

export default async function Page({ searchParams }: { searchParams: Promise<{ next?: string; error?: string }> }) {
  const { next, error } = await searchParams;
  return <SsoPage next={typeof next === "string" ? next : undefined} error={typeof error === "string" ? error.slice(0, 300) : undefined} />;
}
