import { type Metadata } from "next";

import { NotesView } from "~/app/_views/notes";

export const metadata: Metadata = { title: "Note imports" };

export default function Page() {
  return <NotesView />;
}
