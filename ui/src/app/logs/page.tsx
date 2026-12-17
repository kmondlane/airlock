import { type Metadata } from "next";

import { LogsView } from "~/app/_views/logs";

export const metadata: Metadata = { title: "Proxy log" };

export default function Page() {
  return <LogsView />;
}
