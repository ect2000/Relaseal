import { redirect } from "next/navigation";
import { SignupPage } from "../auth-pages";
import { productConfigured } from "@/server/env";
import { currentUser } from "@/server/auth/session";

export const metadata = { title: "Create account", robots: { index: false } };

export default async function Page() {
  if (productConfigured() && (await currentUser())) redirect("/app");
  return <SignupPage />;
}
