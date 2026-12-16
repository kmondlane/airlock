"use client";

import { ArrowRight, CheckCheck, ShieldCheck } from "lucide-react";

import {
  Badge,
  Button,
  Empty,
  ErrorNote,
  Identity,
  PageHeader,
  Section,
  Skeleton,
  Time,
  cx,
  stamp,
  useNow,
} from "~/app/_components/ui";
import { api } from "~/trpc/react";

function via(v: string) {
  if (v === "claude-code") return "Claude Code";
  const [app, file] = v.split(":");
  return file ? `${app![0]!.toUpperCase()}${app!.slice(1)} · ${file}` : v;
}

export function CrossingsView() {
  const utils = api.useUtils();
  const { data, error, isLoading } = api.airlock.crossings.useQuery(undefined, { refetchInterval: 4000 });
  const ack = api.airlock.acknowledge.useMutation({ onSettled: () => void utils.airlock.invalidate() });
  const now = useNow();
  const open = data?.events.filter((e) => !e.acknowledged) ?? [];

  return (
    <>
      <PageHeader
        title="Crossings"
        description="Each time one identity's private details or passages appeared in another: in Claude Code (live) or in imported meeting notes."
        actions={
          open.length > 0 && (
            <Button icon={<CheckCheck className="size-3.5" />} busy={ack.isPending} onClick={() => ack.mutate({ ids: open.map((e) => e.id) })}>
              Acknowledge all ({open.length})
            </Button>
          )
        }
      />
      {error && <ErrorNote>Couldn't read the ledger: {error.message}</ErrorNote>}
      <div className="flex flex-col gap-4">
        <Section title="Events" description="Newest first. Unacknowledged events stay highlighted." flush>
          {isLoading ? (
            <div className="p-4">
              <Skeleton className="h-24 w-full" />
            </div>
          ) : !data?.events.length ? (
            <Empty icon={<ShieldCheck className="size-6" />} title="No crossings recorded">
              Your identities have stayed apart. Crossings are caught live in Claude Code and when you import notes.
            </Empty>
          ) : (
            <ul className="divide-y divide-line">
              {data.events.map((e) => (
                <li
                  key={e.id}
                  className={cx(
                    "grid gap-x-4 gap-y-1.5 px-4 py-3 sm:grid-cols-[minmax(0,1fr)_auto]",
                    !e.acknowledged && "bg-danger-soft/50",
                  )}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-[13px]">
                      <Identity name={e.from} />
                      <ArrowRight className="size-3.5 text-faint" aria-label="into" />
                      <Identity name={e.to} />
                      <Badge tone={e.action === "block" ? "danger" : "warn"}>{e.action === "block" ? "Blocked" : "Warned"}</Badge>
                      <Badge>{e.kind === "context" ? "Passage" : "Detail"}</Badge>
                    </div>
                    <p className="mt-1.5 text-[13px] text-text">{e.detail}</p>
                    <p className="mt-0.5 text-[12px] text-faint">
                      via {via(e.via)} · <span title={stamp(e.ts)}><Time ts={e.ts} now={now} /></span>
                    </p>
                  </div>
                  <div className="flex items-start sm:justify-end">
                    {e.acknowledged ? (
                      <span className="text-[12px] text-faint">Acknowledged</span>
                    ) : (
                      <Button size="sm" busy={ack.isPending && ack.variables?.ids.includes(e.id)} onClick={() => ack.mutate({ ids: [e.id] })}>
                        Acknowledge
                      </Button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Section>

        <Section
          title="Details seen under more than one identity"
          description="From the hashed ledger: airlock stores a keyed fingerprint, never the value, so this list can't show what the detail was."
          flush
        >
          {!data?.shared.length ? (
            <Empty title="None">No private detail has been seen under two identities.</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[600px] text-[13px]">
                <thead>
                  <tr className="border-b border-line text-left text-[12px] text-faint">
                    <th className="px-4 py-2 font-medium">Fingerprint</th>
                    <th className="py-2 pr-4 font-medium">Type</th>
                    <th className="py-2 pr-4 font-medium">Seen in</th>
                    <th className="py-2 pr-4 text-right font-medium">Last seen</th>
                  </tr>
                </thead>
                <tbody>
                  {data.shared.map((s) => (
                    <tr key={s.fp} className="border-b border-line last:border-0">
                      <td className="px-4 py-2.5 font-mono text-[12px] text-muted">{s.fp}</td>
                      <td className="py-2.5 pr-4 font-mono text-[12px]">{s.type}</td>
                      <td className="py-2.5 pr-4">
                        <div className="flex flex-col gap-1">
                          {s.seenIn.map((x) => {
                            const [ident, ...src] = x.split(":");
                            return (
                              <span key={x} className="flex items-center gap-2 text-[12px]">
                                <Identity name={ident!} />
                                <span className="truncate text-faint">{via(src.join(":"))}</span>
                              </span>
                            );
                          })}
                        </div>
                      </td>
                      <td className="py-2.5 pr-4 text-right text-[12px] text-faint">
                        <Time ts={s.last} now={now} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Section>
      </div>
    </>
  );
}
