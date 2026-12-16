"use client";

import { ScrollText } from "lucide-react";
import { useEffect, useRef } from "react";

import { useStatus } from "~/app/_components/shell";
import { Empty, PageHeader, cx } from "~/app/_components/ui";
import { api } from "~/trpc/react";

function tone(line: string) {
  if (/BLOCKED|CROSS-CONTAMINATION|Traceback|Error/.test(line)) return "text-danger";
  if (/WARNING|refused/.test(line)) return "text-warn";
  if (/masked/.test(line)) return "text-text";
  return "text-muted";
}

export function LogsView() {
  const { data: status } = useStatus();
  const { data: lines = [] } = api.airlock.proxyLog.useQuery(undefined, { refetchInterval: 2000 });
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  useEffect(() => {
    const el = box.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <>
      <PageHeader
        title="Proxy log"
        description={
          status?.proxy.up && !status.proxy.managed
            ? "The running proxy was started outside the dashboard, so its log is in that terminal. Below is the log of proxies started from here."
            : "What the proxy printed: one line per request with what was masked, plus blocks and crossings. Values never appear here."
        }
      />
      <div className="overflow-hidden rounded-lg border border-line bg-panel">
        {lines.length === 0 ? (
          <Empty icon={<ScrollText className="size-6" />} title="No log yet">
            Start the proxy from the Overview page and its output appears here.
          </Empty>
        ) : (
          <div
            ref={box}
            onScroll={(e) => {
              const el = e.currentTarget;
              stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
            }}
            className="max-h-[70dvh] overflow-auto px-4 py-3 font-mono text-[12px] leading-[1.7]"
          >
            {lines.map((l, i) => (
              <div key={i} className={cx("whitespace-pre-wrap break-words", tone(l))}>
                {l}
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
