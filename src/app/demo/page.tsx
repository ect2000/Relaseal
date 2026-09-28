import { DemoApp } from "@/components/demo-app";
export const metadata = {
  title: "Interactive demo",
  robots: { index: false, follow: true },
};
export default function Page() {
  return <DemoApp />;
}
