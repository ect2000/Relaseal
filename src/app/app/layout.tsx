import { notFound } from "next/navigation";
import { productConfigured } from "@/server/env";
import "./product.css";

export const metadata = { title: { default: "Workspace", template: "%s · Relaseal" }, robots: { index: false, follow: false } };

export default function AppLayout({ children }: { children: React.ReactNode }) {
  if (!productConfigured()) notFound();
  return children;
}
