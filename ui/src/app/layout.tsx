import "~/styles/globals.css";

import { type Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";

import { Shell } from "~/app/_components/shell";
import { TRPCReactProvider } from "~/trpc/react";

export const metadata: Metadata = {
  title: { default: "airlock", template: "%s · airlock" },
  description: "Local dashboard for the airlock privacy proxy",
  icons: [{ rel: "icon", url: "/icon.svg" }],
};

const sans = Geist({ subsets: ["latin"], variable: "--font-geist-sans" });
const mono = Geist_Mono({ subsets: ["latin"], variable: "--font-geist-mono" });

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`}>
      <body className="font-sans">
        {/*
          DIRECTION CONTRACT (seed 8fb959b0, form: canon — standard dev dashboard; bar: Linear, Vercel, Railway)
          THESIS: one glance answers "am I protected right now?"; everything else is one click deeper.
          OWN-WORLD: a quiet near-black instrument panel; colour is reserved for state (ok / warn / danger)
            and for identity ink (work violet, personal teal), never for decoration.
          STORY: services strip (proxy, local model, policy) -> what left the machine -> what was stopped.
          FIRST VIEWPORT: service status with its one action, 24h figures, latest requests, open crossings.
          FORM: sidebar shell, sectioned panels, dense tables, mono for placeholders, paths and commands.
          FINISH: never a raw private value on screen; every control says what it changes and when it applies.
        */}
        <TRPCReactProvider>
          <Shell>{children}</Shell>
        </TRPCReactProvider>
      </body>
    </html>
  );
}
