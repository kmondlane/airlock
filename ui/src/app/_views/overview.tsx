"use client";

import { ArrowRight, Check, Copy, Cpu, Play, Power, RotateCw, ShieldCheck, Square } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { useStatus } from "~/app/_components/shell";
import { modelState, proxyNote, requestOutcome } from "~/app/_components/states";
import {
  Badge,
  Button,
  Dot,
  Empty,
  ErrorNote,
  Identity,
  PageHeader,
  Section,
  Skeleton,
  Time,
  TypeCounts,
  ago,
  cx,
  useNow,
} from "~/app/_components/ui";
import { api, type RouterOutputs } from "~/trpc/react";

type Status = RouterOutputs["airlock"]["status"];
type Overview = RouterOutputs["airlock"]["overview"];

function useInvalidate() {
  const utils = api.useUtils();
  return () => void utils.airlock.invalidate();
}

function CopyLine({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        void navigator.clipboard.writeText(text);
        setDone(true);
        setTimeout(() => setDone(false), 1400);
      }}
      className="group inline-flex max-w-full items-center gap-2 rounded-md border border-line bg-raised px-2.5 py-1.5 text-left font-mono text-[12px] text-text hover:border-line-strong"
      title="Copy command"
    >
      <span className="truncate">{text}</span>
      {done ? <Check className="size-3.5 shrink-0 text-ok" /> : <Copy className="size-3.5 shrink-0 text-faint group-hover:text-muted" />}
    </button>
  );
}

function ProxyCell({ s, stale }: { s: Status; stale: boolean }) {
  const invalidate = useInvalidate();
  const utils = api.useUtils();
  // show the new state the moment the server answers, not on the next poll
  const opts = {
    onSuccess: (p: Status["proxy"] | undefined) => {
      if (p) utils.airlock.status.setData(undefined, (old) => (old ? { ...old, proxy: p } : old));
    },
    onSettled: invalidate,
  };
  const start = api.airlock.startProxy.useMutation(opts);
  const stop = api.airlock.stopProxy.useMutation(opts);
  const restart = api.airlock.restartProxy.useMutation(opts);
  const now = useNow(5000);
  const p = s.proxy;
  const err = start.error ?? stop.error ?? restart.error;
  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex items-center gap-2 text-[12px] font-medium text-muted">
        <Power className="size-3.5" /> Proxy
      </div>
      <div className="flex items-center gap-2.5">
        <Dot
          tone={stale ? "idle" : p.foreign ? "warn" : !p.up ? "danger" : p.running?.mode === "monitor" ? "warn" : "ok"}
          pulse={p.up && !p.foreign && !stale}
        />
        <span className="text-[17px] font-semibold">
          {p.foreign ? "Port in use" : !p.up ? "Stopped" : p.running?.mode === "monitor" ? "Monitoring" : "Running"}
        </span>
        <span className="font-mono text-[12px] text-faint">127.0.0.1:{p.port}</span>
      </div>
      <p className="text-[12px] text-muted">
        {proxyNote({ ...p, root: s.root, mode: p.running?.mode ?? null }, p.startedAt ? ago(p.startedAt, now) : "")}
      </p>
      <div className="mt-auto flex flex-wrap gap-2">
        {!p.up && !p.canStart && <CopyLine text={`${s.launcher} serve --port ${p.port}`} />}
        {!p.up && p.canStart && (
          <Button variant="primary" icon={<Play className="size-3.5" />} busy={start.isPending} onClick={() => start.mutate({})}>
            Start proxy
          </Button>
        )}
        {p.up && !p.foreign && p.managed && (
          <>
            <Button icon={<RotateCw className="size-3.5" />} busy={restart.isPending} onClick={() => restart.mutate()}>
              Restart
            </Button>
            <Button variant="danger" icon={<Square className="size-3" />} busy={stop.isPending} onClick={() => stop.mutate()}>
              Stop
            </Button>
          </>
        )}
      </div>
      {err && <ErrorNote>{err.message}</ErrorNote>}
    </div>
  );
}

function ModelCell({ s }: { s: Status }) {
  const invalidate = useInvalidate();
  const utils = api.useUtils();
  const set = api.airlock.setModelLoaded.useMutation({
    onSuccess: (o) => {
      if (o) utils.airlock.status.setData(undefined, (old) => (old ? { ...old, ollama: o } : old));
    },
    onSettled: invalidate,
  });
  const lm = s.ollama;
  const loaded = lm.loaded.some((m) => m.name === lm.model || m.name === `${lm.model}:latest`);
  const enabled = s.proxy.running?.localModel ?? s.policy.localModel;
  const off = !enabled;
  const { tone, state, note, command } = modelState({
    enabled,
    up: lm.up,
    hasModel: lm.hasModel,
    loaded,
    model: lm.model,
    base: lm.base,
    failClosed: s.proxy.running?.failClosed ?? s.policy.failClosed,
    monitor: s.proxy.running?.mode === "monitor",
  });
  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex items-center gap-2 text-[12px] font-medium text-muted">
        <Cpu className="size-3.5" /> Local model
      </div>
      <div className="flex items-center gap-2.5">
        <Dot tone={tone} />
        <span className="text-[17px] font-semibold">{state}</span>
        <span className="truncate font-mono text-[12px] text-faint">{lm.model}</span>
      </div>
      <p className="text-[12px] text-muted">{note}</p>
      <div className="mt-auto flex flex-wrap items-center gap-2">
        {lm.up && lm.hasModel && !off && (
          <Button
            variant={loaded ? "secondary" : "primary"}
            busy={set.isPending}
            onClick={() => set.mutate({ model: lm.model, load: !loaded })}
          >
            {loaded ? "Unload" : "Load now"}
          </Button>
        )}
        {command && <CopyLine text={command} />}
        {(off || !lm.up) && (
          <Link href="/settings" className="text-[12px] text-accent hover:underline">
            Model settings
          </Link>
        )}
      </div>
      {set.error && <ErrorNote>{set.error.message}</ErrorNote>}
    </div>
  );
}

function PolicyCell({ s }: { s: Status }) {
  const monitor = s.proxy.running?.mode === "monitor";
  const rows: [boolean, string, string][] = [
    ...(monitor ? ([[false, "", "Monitor mode: nothing is masked or blocked"]] as [boolean, string, string][]) : []),
    // what the running proxy does (serve --fail-open overrides the file), else what the file says
    [s.proxy.running?.failClosed ?? s.policy.failClosed, "Fails closed", "Fails open: sends with rules only if the model fails"],
    [s.policy.onCross === "block", "Blocks crossings", "Only warns on crossings"],
    [!s.policy.allowImages, "Withholds images and PDFs", "Sends images and PDFs unchecked"],
  ];
  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex items-center gap-2 text-[12px] font-medium text-muted">
        <ShieldCheck className="size-3.5" /> Policy
      </div>
      {s.configError && (
        <p className="text-[12px] text-danger">
          The dashboard can't read the config file, so these are the defaults, not your settings. Settings says what to fix.
        </p>
      )}
      <ul className={cx("flex flex-col gap-2", s.configError && "opacity-60")}>
        {rows.map(([good, yes, no]) => (
          <li key={yes || no} className="flex items-center gap-2 text-[13px]">
            <Dot tone={good ? "ok" : "warn"} />
            <span className={good ? "text-text" : "text-warn"}>{good ? yes : no}</span>
          </li>
        ))}
      </ul>
      {s.pendingRestart && (
        <p className="text-[12px] text-warn">Saved settings aren't in effect until the proxy restarts.</p>
      )}
      <Link href="/settings" className="mt-auto text-[12px] text-accent hover:underline">
        Change policy
      </Link>
    </div>
  );
}

function Services() {
  const { data, isError, dataUpdatedAt } = useStatus();
  const now = useNow(5000);
  if (!data)
    return isError ? (
      <ErrorNote>Can't read airlock's status from the dashboard server.</ErrorNote>
    ) : (
      <Skeleton className="h-48 w-full rounded-lg" />
    );
  return (
    <div className="flex flex-col gap-2">
    {isError && <ErrorNote>Can't read status. Last checked {ago(dataUpdatedAt / 1000, now)}; what's shown may be out of date.</ErrorNote>}
    <div className="grid overflow-hidden rounded-lg border border-line bg-panel md:grid-cols-3 md:divide-x divide-y md:divide-y-0 divide-line">
      <ProxyCell s={data} stale={isError} />
      <ModelCell s={data} />
      <PolicyCell s={data} />
    </div>
    </div>
  );
}

function Activity({ o }: { o: Overview }) {
  const max = Math.max(1, ...o.hours.map((h) => h.sent + h.blocked));
  const figures = [
    { label: "Requests", value: o.totals.requests, tone: "" },
    { label: "Values masked", value: o.totals.masked, tone: "" },
    { label: "Blocked", value: o.totals.blocked, tone: o.totals.blocked ? "text-danger" : "" },
    { label: "Crossings", value: o.totals.crossings, tone: o.totals.crossings ? "text-danger" : "" },
  ];
  return (
    <section aria-label="Last 24 hours" className="overflow-hidden rounded-lg border border-line bg-panel">
      <div className="grid gap-px bg-line lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
        <dl className="grid grid-cols-2 gap-px bg-line sm:grid-cols-4 lg:grid-cols-2">
          {figures.map((f) => (
            <div key={f.label} className="bg-panel px-4 py-3.5">
              <dt className="text-[12px] text-muted">{f.label}</dt>
              <dd className={cx("mt-1 text-[22px] font-semibold tracking-[-0.02em] tabular", f.tone)}>{f.value.toLocaleString()}</dd>
            </div>
          ))}
        </dl>
        <div className="flex flex-col bg-panel px-4 pb-3 pt-3.5">
          <div className="flex items-center justify-between text-[12px] text-muted">
            <span>Requests per hour</span>
            <span className="flex items-center gap-3">
              <span className="flex items-center gap-1.5">
                <span className="size-2 rounded-[2px] bg-accent/70" /> sent
              </span>
              <span className="flex items-center gap-1.5">
                <span className="size-2 rounded-[2px] bg-danger" /> blocked
              </span>
            </span>
          </div>
          <div className="mt-3 flex h-[104px] items-end gap-[3px]" role="img" aria-label="Requests per hour over the last 24 hours">
            {o.hours.map((h) => {
              const total = h.sent + h.blocked;
              const label = `${new Date(h.start * 1000).toLocaleTimeString([], { hour: "numeric" })}: ${h.sent} sent, ${h.blocked} blocked`;
              return (
                <div key={h.start} title={label} className="group flex h-full flex-1 flex-col justify-end">
                  <div
                    className="flex w-full flex-col justify-end overflow-hidden rounded-[2px] transition-[height] duration-500 ease-out-expo"
                    style={{ height: total ? `${Math.max(6, (total / max) * 100)}%` : "2px" }}
                  >
                    {total === 0 ? (
                      <div className="h-full bg-line" />
                    ) : (
                      <>
                        <div className="bg-danger" style={{ flexGrow: h.blocked }} />
                        <div className="bg-accent/70 group-hover:bg-accent" style={{ flexGrow: h.sent }} />
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
          <div className="mt-1.5 flex justify-between text-[11px] text-faint">
            <span>24h ago</span>
            <span>now</span>
          </div>
        </div>
      </div>
    </section>
  );
}

function RecentRequests({ o }: { o: Overview }) {
  const now = useNow();
  const launcher = useStatus().data?.launcher ?? "bin/airlock";
  return (
    <Section
      title="Latest requests"
      description="What left this machine, as placeholders, and what was stopped."
      flush
      actions={
        <Link href="/requests" className="inline-flex items-center gap-1 text-[12px] text-accent hover:underline">
          All requests <ArrowRight className="size-3.5" />
        </Link>
      }
    >
      {o.recent.length === 0 ? (
        <Empty title="No requests yet">
          Start Claude Code through airlock and its requests show up here:
          <div className="mt-3 flex justify-center">
            <CopyLine text={`${launcher} run --identity work -- claude`} />
          </div>
        </Empty>
      ) : (
        <ul className="divide-y divide-line">
          {o.recent.map((r) => (
            <li key={r.id}>
              <Link
                href={`/requests?open=${encodeURIComponent(r.id)}`}
                className="grid grid-cols-[72px_96px_minmax(0,1fr)] items-center gap-3 px-4 py-2.5 text-[13px] transition-colors hover:bg-hover/50"
              >
              <span className="text-[12px] text-faint">
                <Time ts={r.ts} now={now} />
              </span>
              <Identity name={r.identity} className="text-[12px]" />
              <span className="flex min-w-0 items-center justify-between gap-3">
                {r.blocked || r.wouldBlock ? (
                  <span className="flex min-w-0 items-center gap-2" title={r.blocked ?? r.wouldBlock ?? ""}>
                    <Badge tone={requestOutcome(r).tone}>{requestOutcome(r).label}</Badge>
                    <span className="truncate text-muted">{(r.blocked ?? r.wouldBlock ?? "").replace(/^airlock[^:]*:\s*/, "")}</span>
                  </span>
                ) : (
                  <TypeCounts counts={r.redacted} max={3} />
                )}
                {!r.blocked && r.localModel && <Badge>model</Badge>}
              </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function RecentCrossings({ o }: { o: Overview }) {
  const now = useNow();
  return (
    <Section
      title="Crossings"
      description="One identity's context showing up in another."
      flush
      actions={
        <Link href="/crossings" className="inline-flex items-center gap-1 text-[12px] text-accent hover:underline">
          Review <ArrowRight className="size-3.5" />
        </Link>
      }
    >
      {o.crossings.length === 0 ? (
        <Empty title="No crossings">Work and personal have stayed apart.</Empty>
      ) : (
        <ul className="divide-y divide-line">
          {o.crossings.map((e) => (
            <li key={e.id} className={cx("px-4 py-2.5", !e.acknowledged && "bg-danger-soft/40")}>
              <div className="flex items-center gap-2 text-[12px]">
                <Identity name={e.from} />
                <ArrowRight className="size-3 text-faint" />
                <Identity name={e.to} />
                <span className="ml-auto text-[12px] text-faint">
                  <Time ts={e.ts} now={now} />
                </span>
              </div>
              <p className="mt-1 truncate text-[12px] text-muted" title={e.detail}>
                {e.detail}
              </p>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function ByType({ o }: { o: Overview }) {
  const max = Math.max(1, ...o.byType.map(([, n]) => n));
  return (
    <Section title="Masked by type" description="Last 24 hours.">
      {o.byType.length === 0 ? (
        <p className="text-[12px] text-faint">Nothing masked yet.</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {o.byType.map(([t, n]) => (
            <li key={t} className="grid grid-cols-[76px_minmax(0,1fr)_40px] items-center gap-3">
              <span className="font-mono text-[12px] text-muted">{t}</span>
              <span className="h-1.5 overflow-hidden rounded-full bg-hover">
                <span className="block h-full rounded-full bg-accent/80" style={{ width: `${(n / max) * 100}%` }} />
              </span>
              <span className="text-right text-[12px] tabular">{n}</span>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

export function OverviewView() {
  const { data: o, error } = api.airlock.overview.useQuery(undefined, { refetchInterval: 3000 });
  const now = useNow(5000);
  return (
    <>
      <PageHeader
        title="Overview"
        description={
          o?.lastRequestAt
            ? `Last request ${ago(o.lastRequestAt, now)}. Figures cover the last 24 hours.`
            : "Figures cover the last 24 hours."
        }
      />
      <div className="flex flex-col gap-4">
        <Services />
        {error && <ErrorNote>Couldn't read airlock's data: {error.message}</ErrorNote>}
        {!o ? (
          <Skeleton className="h-44 w-full rounded-lg" />
        ) : (
          <>
            <Activity o={o} />
            <div className="grid gap-4 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
              <RecentRequests o={o} />
              <div className="flex flex-col gap-4">
                <RecentCrossings o={o} />
                <ByType o={o} />
              </div>
            </div>
          </>
        )}
      </div>
    </>
  );
}
