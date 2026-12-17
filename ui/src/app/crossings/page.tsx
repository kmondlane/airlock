import { type Metadata } from "next";

import { CrossingsView } from "~/app/_views/crossings";

export const metadata: Metadata = { title: "Crossings" };

export default function Page() {
  return <CrossingsView />;
}
