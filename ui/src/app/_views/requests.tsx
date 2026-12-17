"use client";

import { ChevronRight, Inbox, Pause, Play } from "lucide-react";
import { Fragment, useEffect, useRef, useState } from "react";

import {
  Badge,
  Button,
  Empty,
  ErrorNote,
  Identity,
  PageHeader,
  Placeholder,
  Segmented,
  Select,
  Skeleton,
  TypeCounts,
  clock,
  cx,
  stamp,
} from "~/app/_components/ui";
import { requestOutcome } from "~/app/_components/states";
import { api } from "~/trpc/react";

export function RequestsView() {
  const [identity, setIdentity] = useState("");
  const [outcome, setOutcome] = useState<"all" | "sent" | "blocked">("all");
  const [type, setType] = useState("");
  const [live, setLive] = useState(true);
  const [open, setOpen] = useState<string | null>(null);
  // arriving from an Overview row: open that request
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get("open");
    if (id) setOpen(id);
  }, []);
  const { data, error, isLoading } = api.airlock.requests.useQuery(
    { identity: identity || undefined, outcome, type: type || undefined, limit: 200 },
    { refetchInterval: live ? 2000 : false, placeholderData: (prev) => prev },
  );

  // rows that arrived since the last render get one highlight
  const seen = useRef<Set<string> | null>(null);
  const fresh = new Set<string>();
  if (data && seen.current) for (const r of data.rows) if (!seen.current.has(r.id)) fresh.add(r.id);
  useEffect(() => {
    if (data) seen.current = new Set(data.rows.map((r) => r.id));
  }, [data]);

  return (
    <>
      <PageHeader
        title="Requests"
        description="Every request Claude Code sent through airlock. Values are never stored: only their types and placeholders."
        actions={
          <Button
            variant="ghost"
            icon={live ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}
            onClick={() => setLive(!live)}
            aria-pressed={live}
          >
            {live ? "Live" : "Paused"}
          </Button>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Segmented
          label="Outcome"
          value={outcome}
          onChange={setOutcome}
          options={[
            { value: "all", label: "All" },
            { value: "sent", label: "Sent" },
            { value: "blocked", label: "Blocked" },
          ]}
        />
        <Select label="Identity" value={identity} onChange={setIdentity} className="h-7! w-auto text-[12px]!">
          <option value="">All identities</option>
          {data?.identities.map((i) => (
            <option key={i} value={i}>
              {i}
            </option>
          ))}
        </Select>
        <Select label="Masked type" value={type} onChange={setType} className="h-7! w-auto text-[12px]!">
          <option value="">Any masked type</option>
          {data?.types.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </Select>
        {data && (
          <span className="ml-auto text-[12px] text-faint tabular">
            {data.matched === data.total ? `${data.total} requests` : `${data.matched} of ${data.total} requests`}
            {data.matched > data.rows.length && `, newest ${data.rows.length} shown`}
          </span>
        )}
      </div>

      {error && <ErrorNote>Couldn't read the audit log: {error.message}</ErrorNote>}

      <div className="overflow-hidden rounded-lg border border-line bg-panel">
        {isLoading ? (
          <div className="flex flex-col gap-2 p-4">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-6 w-full" />
            ))}
          </div>
        ) : !data?.rows.length ? (
          <Empty icon={<Inbox className="size-6" />} title={data?.total ? "No requests match these filters" : "No requests yet"}>
            {data?.total ? "Clear a filter to see more." : "Requests appear here as soon as Claude Code runs through airlock."}
          </Empty>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse text-[13px]">
              <thead>
                <tr className="border-b border-line text-left text-[12px] font-medium text-faint">
                  <th className="w-8 py-2 pl-3" />
                  <th className="py-2 pr-4 font-medium">Time</th>
                  <th className="py-2 pr-4 font-medium">Identity</th>
                  <th className="py-2 pr-4 font-medium">Outcome</th>
                  <th className="py-2 pr-4 font-medium">Masked</th>
                  <th className="py-2 pr-4 text-right font-medium">Placeholders</th>
                </tr>
              </thead>
              <tbody>
                {data.rows.map((r) => {
                  const isOpen = open === r.id;
                  const total = Object.values(r.redacted).reduce((a, b) => a + b, 0);
                  const outcome = requestOutcome(r);
                  const reason = r.blocked ?? r.wouldBlock;
                  return (
                    <Fragment key={r.id}>
                      <tr
                        onClick={() => setOpen(isOpen ? null : r.id)}
                        className={cx(
                          "cursor-pointer border-b border-line transition-colors hover:bg-hover/50",
                          isOpen && "bg-hover/40",
                          fresh.has(r.id) && "row-new",
                        )}
                      >
                        <td className="py-2.5 pl-3">
                          <button
                            type="button"
                            aria-expanded={isOpen}
                            aria-label={isOpen ? "Hide details" : "Show details"}
                            className="rounded p-0.5 text-faint hover:text-text"
                          >
                            <ChevronRight className={cx("size-3.5 transition-transform duration-200", isOpen && "rotate-90")} />
                          </button>
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-4 text-muted tabular" title={stamp(r.ts)}>
                          {clock(r.ts)}
                        </td>
                        <td className="py-2.5 pr-4">
                          <Identity name={r.identity} />
                        </td>
                        <td className="py-2.5 pr-4">
                          <Badge tone={outcome.tone}>{outcome.label}</Badge>
                        </td>
                        <td className="py-2.5 pr-4">
                          {reason ? (
                            <span className="line-clamp-1 text-[12px] text-muted" title={reason}>
                              {reason.replace(/^airlock[^:]*:\s*/, "")}
                            </span>
                          ) : (
                            <TypeCounts counts={r.redacted} />
                          )}
                        </td>
                        <td className="py-2.5 pr-4 text-right text-muted tabular">{r.placeholders.length || total || "–"}</td>
                      </tr>
                      {isOpen && (
                        <tr className="border-b border-line bg-raised">
                          <td />
                          <td colSpan={5} className="py-3.5 pr-4">
                            <dl className="grid gap-3 text-[12px] sm:grid-cols-[120px_minmax(0,1fr)]">
                              {r.blocked && (
                                <>
                                  <dt className="text-faint">Why blocked</dt>
                                  <dd className="text-danger">{r.blocked}</dd>
                                </>
                              )}
                              {r.monitor && (
                                <>
                                  <dt className="text-faint">Monitor mode</dt>
                                  <dd className="text-warn">
                                    {r.wouldBlock
                                      ? `Sent unchanged. In enforce mode it would have been blocked: ${r.wouldBlock}`
                                      : "Sent unchanged. In enforce mode the values below would have been masked."}
                                  </dd>
                                </>
                              )}
                              <dt className="text-faint">{outcome.sentAs}</dt>
                              <dd className="flex flex-wrap gap-1.5">
                                {r.placeholders.length ? r.placeholders.map((p) => <Placeholder key={p} text={p} />) : <span className="text-muted">No placeholders: nothing private was found.</span>}
                              </dd>
                              <dt className="text-faint">Checked by</dt>
                              <dd className="text-text">{outcome.checkedBy}</dd>
                              {r.imagesDropped > 0 && (
                                <>
                                  <dt className="text-faint">Withheld</dt>
                                  <dd>{r.imagesDropped} image or PDF block{r.imagesDropped === 1 ? "" : "s"}</dd>
                                </>
                              )}
                              <dt className="text-faint">Endpoint</dt>
                              <dd className="font-mono text-[12px] text-muted">{r.path}</dd>
                              <dt className="text-faint">At</dt>
                              <dd className="text-muted tabular">{stamp(r.ts)}</dd>
                            </dl>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
