"use client";

import { RotateCw } from "lucide-react";
import { useEffect, useState } from "react";

import { useStatus } from "~/app/_components/shell";
import { Button, ErrorNote, cx } from "~/app/_components/ui";
import { api, type RouterOutputs } from "~/trpc/react";

export type Settings = RouterOutputs["airlock"]["settings"]["settings"];

export function useSettingsDraft() {
  const utils = api.useUtils();
  const q = api.airlock.settings.useQuery(undefined, {
    refetchOnWindowFocus: false,
    // an unreadable file gets fixed outside the dashboard: pick that up
    refetchInterval: (query) => (query.state.data?.error ? 3000 : false),
  });
  const [draft, setDraft] = useState<Settings | null>(null);
  const [savedAt, setSavedAt] = useState<number | null>(null);
  const save = api.airlock.saveSettings.useMutation({
    onSuccess: (r) => {
      utils.airlock.settings.setData(undefined, r);
      setDraft(structuredClone(r.settings));
      setSavedAt(Date.now());
      void utils.airlock.status.invalidate();
    },
  });
  useEffect(() => {
    // with an error, q.data.settings are only defaults: never offer them for editing
    if (q.data && !q.data.error && !draft) setDraft(structuredClone(q.data.settings));
  }, [q.data, draft]);
  const dirty = Boolean(q.data && draft && JSON.stringify(q.data.settings) !== JSON.stringify(draft));
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);
  return {
    q,
    draft,
    update: (fn: (d: Settings) => void) =>
      setDraft((d) => {
        if (!d) return d;
        const next = structuredClone(d);
        fn(next);
        return next;
      }),
    dirty,
    save,
    savedAt,
    reset: () => q.data && setDraft(structuredClone(q.data.settings)),
  };
}

export function SaveBar({ s }: { s: ReturnType<typeof useSettingsDraft> }) {
  const { data: status } = useStatus();
  const utils = api.useUtils();
  const restart = api.airlock.restartProxy.useMutation({
    onSuccess: (p) => {
      if (p) utils.airlock.status.setData(undefined, (old) => (old ? { ...old, proxy: p } : old));
    },
    onSettled: () => void utils.airlock.invalidate(),
  });
  // managed proxy: the server knows if the config is newer than the process; external: only this page knows
  const needsRestart = Boolean(
    status?.proxy.up && (status.pendingRestart ?? (s.savedAt !== null)),
  );
  if (!s.dirty && !needsRestart && !s.save.error) return null;
  return (
    <div className="sticky bottom-4 z-10 mt-6">
      <div
        className={cx(
          "flex flex-wrap items-center gap-3 rounded-lg border bg-panel px-4 py-3 shadow-pop",
          s.dirty ? "border-accent/50" : "border-line-strong",
        )}
      >
        {s.dirty ? (
          <>
            <span className="text-[13px] font-medium">Unsaved changes</span>
            <span className="min-w-0 break-all text-[12px] text-muted">Saves to {s.q.data?.path}. The proxy applies it on its next restart.</span>
            <div className="ml-auto flex gap-2">
              <Button variant="ghost" onClick={s.reset} disabled={s.save.isPending}>
                Discard
              </Button>
              <Button variant="primary" busy={s.save.isPending} onClick={() => s.draft && s.save.mutate(s.draft)}>
                Save changes
              </Button>
            </div>
          </>
        ) : needsRestart ? (
          <>
            <span className="text-[13px] font-medium">Not in effect yet.</span>
            <span className="text-[12px] text-muted">
              {status?.proxy.managed
                ? "Saved settings apply when the proxy restarts."
                : "The running proxy was started outside the dashboard: restart it from its terminal to apply."}
            </span>
            {status?.proxy.managed && (
              <Button
                className="ml-auto"
                variant="primary"
                icon={<RotateCw className="size-3.5" />}
                busy={restart.isPending}
                onClick={() => restart.mutate()}
              >
                Restart proxy
              </Button>
            )}
          </>
        ) : null}
        {(s.save.error ?? restart.error) && (
          <div className="w-full">
            <ErrorNote>{(s.save.error ?? restart.error)!.message}</ErrorNote>
          </div>
        )}
      </div>
    </div>
  );
}
