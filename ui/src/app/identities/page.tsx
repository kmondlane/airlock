import { type Metadata } from "next";

import { IdentitiesView } from "~/app/_views/identities";

export const metadata: Metadata = { title: "Identities" };

export default function Page() {
  return <IdentitiesView />;
}
