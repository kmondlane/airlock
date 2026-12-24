"use client";

import { ScrollText } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { Empty, ErrorNote, PageHeader, Segmented, Skeleton, cx } from "~/app/_components/ui";
import { api, type RouterOutputs } from "~/trpc/react";

type Source = RouterOutputs["airlock"]["proxyLog"]["source"];

const LABEL: Record<Source, string> = { run: "airlock run", dashboard: "Started here" };

function tone(line: string) {
  if (/BLOCKED|CROSS-CONTAMINATION|Traceback|Error/.test(line)) return "text-danger";
  if (/WARNING|refused/.test(line)) return "text-warn";
  if (/masked/.test(line)) return "text-text";
  return "text-muted";
}

export function LogsView() {
  // until one is picked, the server shows the log that was written to last
  const [picked, setPicked] = useState<Source | undefined>(undefined);
  const { data, error } = api.airlock.proxyLog.useQuery({ source: picked }, { refetchInterval: 2000, placeholderData: (prev) => prev });
  const box = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  useEffect(() => {
    const el = box.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [data]);

  return (
    <>
      <PageHeader
        title="Proxy log"
        description={
          <>
            {data?.source === "run"
              ? "From the proxies that airlock run starts for its sessions, newest at the bottom."
              : "From the proxies started on the Overview page, newest at the bottom."}{" "}
            A proxy you start with airlock serve prints to its own terminal instead.
          </>
        }
        actions={
          data &&
          data.sources.length > 1 && (
            <Segmented
              label="Which log"
              value={picked ?? data.source}
              onChange={(s) => {
                stick.current = true;
                setPicked(s);
              }}
              options={data.sources.map((s) => ({ value: s, label: LABEL[s] }))}
            />
          )
        }
      />
      {error && (
        <div className="mb-4">
          <ErrorNote>Couldn't read the log: {error.message}</ErrorNote>
        </div>
      )}
      <div className="overflow-hidden rounded-lg border border-line bg-panel">
        {!data ? (
          <Skeleton className="h-40 w-full" />
        ) : data.lines.length === 0 ? (
          <Empty icon={<ScrollText className="size-6" />} title="No log yet">
            Run airlock run -- claude, or start the proxy from the Overview page, and its output appears here.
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
            {data.lines.map((l, i) => (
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
