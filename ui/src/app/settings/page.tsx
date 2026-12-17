import { type Metadata } from "next";

import { SettingsView } from "~/app/_views/settings";

export const metadata: Metadata = { title: "Settings" };

export default function Page() {
  return <SettingsView />;
}
