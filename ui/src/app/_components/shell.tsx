"use client";

import {
  ArrowLeftRight,
  FileInput,
  LayoutDashboard,
  ListTree,
  ScrollText,
  SlidersHorizontal,
  Users,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { type ReactNode, useEffect, useRef } from "react";

import { api } from "~/trpc/react";
import { modelState, proxyLook } from "./states";
import { cx, Dot } from "./ui";

const NAV = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/requests", label: "Requests", icon: ListTree },
  { href: "/crossings", label: "Crossings", icon: ArrowLeftRight },
  { href: "/identities", label: "Identities", icon: Users },
  { href: "/settings", label: "Settings", icon: SlidersHorizontal },
  { href: "/notes", label: "Note imports", icon: FileInput },
  { href: "/logs", label: "Proxy log", icon: ScrollText },
];

/** Two doors with a chamber between them. */
function Mark() {
  return (
    <svg viewBox="0 0 24 24" className="size-6" aria-hidden>
      <rect x="1.5" y="3" width="21" height="18" rx="5" fill="var(--accent)" />
      <rect x="6" y="7" width="3" height="10" rx="1" fill="var(--bg)" />
      <rect x="15" y="7" width="3" height="10" rx="1" fill="var(--bg)" />
      <circle cx="12" cy="12" r="1.6" fill="var(--bg)" />
    </svg>
  );
}

export function useStatus() {
  return api.airlock.status.useQuery(undefined, { refetchInterval: 3000, refetchIntervalInBackground: false });
}

function ServiceLine({ label, tone, detail, pulse }: { label: string; tone: "ok" | "warn" | "danger" | "idle"; detail: string; pulse?: boolean }) {
  return (
    <div className="flex items-center gap-2.5 py-1">
      <Dot tone={tone} pulse={pulse} />
      <div className="min-w-0 leading-tight">
        <div className="text-[12px] font-medium text-text">{label}</div>
        <div className="truncate text-[12px] text-faint">{detail}</div>
      </div>
    </div>
  );
}

function SidebarStatus() {
  const { data, isError } = useStatus();
  if (isError || !data)
    return <ServiceLine label="Dashboard" tone={isError ? "danger" : "idle"} detail={isError ? "can't reach its server" : "checking…"} />;
  const lm = data.ollama;
  const loaded = lm.loaded.some((m) => m.name === lm.model || m.name === `${lm.model}:latest`);
  const model = modelState({
    enabled: data.proxy.running?.localModel ?? data.policy.localModel,
    up: lm.up,
    hasModel: lm.hasModel,
    loaded,
    model: lm.model,
    base: lm.base,
    failClosed: data.proxy.running?.failClosed ?? data.policy.failClosed,
    monitor: data.proxy.running?.mode === "monitor",
  });
  const proxy = proxyLook({ ...data.proxy, root: data.root, mode: data.proxy.running?.mode ?? null });
  return (
    <>
      <ServiceLine
        label="Proxy"
        tone={proxy.tone}
        pulse={data.proxy.up}
        detail={data.proxy.up ? `127.0.0.1:${data.proxy.port}` : data.proxy.runs === 0 ? "off, no session needs it" : "not running"}
      />
      <ServiceLine label="Local model" tone={model.tone} detail={model.short} />
    </>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const path = usePathname();
  const { data, isError } = useStatus();
  const open = data?.unacknowledged ?? 0;
  const nav = useRef<HTMLElement>(null);
  useEffect(() => {
    nav.current?.querySelector("[aria-current=page]")?.scrollIntoView({ inline: "nearest", block: "nearest" });
  }, [path]);
  return (
    <div className="min-h-dvh md:grid md:grid-cols-[232px_minmax(0,1fr)]">
      <aside className="sticky top-0 z-20 flex flex-col border-b border-line bg-bg/95 backdrop-blur md:h-dvh md:border-b-0 md:border-r">
        <div className="flex items-center gap-2.5 px-4 py-3.5 md:py-5">
          <Mark />
          <span className="text-[15px] font-semibold tracking-[-0.01em]">airlock</span>
          <span className="ml-1 hidden rounded border border-line px-1.5 py-px font-mono text-[10.5px] text-faint md:inline">local</span>
          {/* on narrow screens the sidebar status is hidden, so keep proxy state in the top bar */}
          <Link href="/" className="ml-auto flex items-center gap-1.5 text-[12px] text-muted md:hidden">
            <Dot tone={!data || isError ? "idle" : data.proxy.up ? "ok" : "danger"} />
            {!data || isError ? "Unknown" : data.proxy.up ? "Proxy running" : "Proxy stopped"}
          </Link>
        </div>
        <nav ref={nav} aria-label="Main" className="flex gap-0.5 overflow-x-auto px-2 pb-2 [scrollbar-width:none] [mask-image:linear-gradient(to_right,black_85%,transparent)] md:flex-col md:overflow-visible md:pb-0 md:[mask-image:none]">
          {NAV.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? path === "/" : path.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={cx(
                  "flex h-8 shrink-0 items-center gap-2.5 rounded-md px-2.5 text-[13px] transition-colors",
                  active ? "bg-hover font-medium text-text" : "text-muted hover:bg-hover/60 hover:text-text",
                )}
              >
                <Icon className={cx("size-4", active ? "text-text" : "text-faint")} strokeWidth={1.75} />
                {label}
                {href === "/crossings" && open > 0 && (
                  <span className="ml-auto rounded-full bg-danger-soft px-1.5 text-[11px] font-semibold leading-[18px] text-danger tabular">
                    {open}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>
        <div className="mt-auto hidden border-t border-line px-4 py-3 md:block">
          <SidebarStatus />
        </div>
      </aside>
      <main className="min-w-0 px-4 pb-16 pt-6 md:px-8 md:pt-8">
        <div className="mx-auto max-w-[1180px]">{children}</div>
      </main>
    </div>
  );
}
