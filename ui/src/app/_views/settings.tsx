"use client";

import { type ReactNode } from "react";

import { SaveBar, useSettingsDraft } from "~/app/_components/settings-draft";
import { useStatus } from "~/app/_components/shell";
import { failClosedHint } from "~/app/_components/states";
import {
  Badge,
  ErrorNote,
  PageHeader,
  Section,
  Segmented,
  Select,
  Skeleton,
  TagInput,
  Toggle,
  inputClass,
} from "~/app/_components/ui";

function Row({ id, label, hint, control, warn }: { id: string; label: string; hint: ReactNode; control: ReactNode; warn?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 py-3.5">
      <div className="min-w-0 max-w-[62ch] flex-1">
        <label htmlFor={id} className="text-[13px] font-medium">
          {label}
        </label>
        <p className="mt-0.5 text-[12px] leading-relaxed text-muted">{hint}</p>
        {warn && <p className="mt-1 text-[12px] text-warn">{warn}</p>}
      </div>
      <div className="shrink-0">{control}</div>
    </div>
  );
}

function fmtSize(b: number) {
  return b > 1e9 ? `${(b / 1e9).toFixed(1)} GB` : `${Math.round(b / 1e6)} MB`;
}

export function SettingsView() {
  const s = useSettingsDraft();
  const { data: status } = useStatus();
  const d = s.draft;
  const installed = status?.ollama.installed ?? [];
  const models = d && !installed.some((m) => m.name === d.local_model.model) ? [{ name: d.local_model.model, size: 0, params: null }, ...installed] : installed;

  return (
    <>
      <PageHeader title="Settings" description={s.q.data ? <>Stored in <code className="font-mono text-[12px] break-all">{s.q.data.path}</code>{!s.q.data.exists && " (not created yet: airlock is using its defaults)"}. Changes apply when the proxy restarts.</> : undefined} />
      {s.q.data?.error && <div className="mb-4"><ErrorNote>{s.q.data.error}</ErrorNote></div>}
      {s.q.data?.error && !d ? null : !d ? (
        <Skeleton className="h-96 w-full rounded-lg" />
      ) : (
        <div className="flex flex-col gap-4">
          <Section title="Protection">
            <div className="-my-3.5 divide-y divide-line">
              <Row
                id="fail-closed"
                label="Fail closed"
                hint={failClosedHint(s.q.data?.onModelUnsure ?? "allow")}
                warn={!d.fail_closed && "Off: requests can leave with only the rules checking them."}
                control={<Toggle id="fail-closed" label="Fail closed" checked={d.fail_closed} onChange={(v) => s.update((x) => (x.fail_closed = v))} />}
              />
              <Row
                id="on-cross"
                label="When identities cross"
                hint="Block stops the request and nothing is sent. Warn sends it and records the crossing."
                control={
                  <Segmented
                    id="on-cross"
                    label="When identities cross"
                    value={d.on_cross_identity}
                    onChange={(v) => s.update((x) => (x.on_cross_identity = v))}
                    options={[
                      { value: "block", label: "Block" },
                      { value: "warn", label: "Warn" },
                    ]}
                  />
                }
              />
              <Row
                id="images"
                label="Send images and PDFs"
                hint="They can't be checked as text, so by default they are replaced with a note."
                warn={d.allow_images && "On: screenshots and PDFs leave unchecked."}
                control={<Toggle id="images" label="Send images and PDFs" checked={d.allow_images} onChange={(v) => s.update((x) => (x.allow_images = v))} />}
              />
              <Row
                id="shingles"
                label="Passage threshold"
                hint="How many overlapping 8-word passages from another identity make a crossing. Lower catches more and flags more."
                control={
                  <input
                    id="shingles"
                    type="number"
                    min={1}
                    max={100}
                    value={d.shingle_threshold}
                    onChange={(e) => s.update((x) => (x.shingle_threshold = Math.max(1, Math.min(100, Number(e.target.value) || 1))))}
                    className={`${inputClass} w-20 text-right tabular`}
                  />
                }
              />
              <Row
                id="notify"
                label="Desktop notifications"
                hint="Show a system notification when a crossing is caught."
                control={<Toggle id="notify" label="Desktop notifications" checked={d.desktop_notifications} onChange={(v) => s.update((x) => (x.desktop_notifications = v))} />}
              />
            </div>
          </Section>

          <Section
            title="Local model"
            description="Finds names, companies and other context the rules can't know. Runs in Ollama on this machine."
            actions={status && <Badge tone={status.ollama.up ? "ok" : "danger"}>{status.ollama.up ? "Ollama running" : "Ollama not reachable"}</Badge>}
          >
            <div className="-my-3.5 divide-y divide-line">
              <Row
                id="lm-enabled"
                label="Use the local model"
                hint="Off means rules only: secrets, emails, numbers and your denylist are still masked."
                warn={!d.local_model.enabled && "Names of people and companies won't be caught."}
                control={
                  <Toggle id="lm-enabled" label="Use the local model" checked={d.local_model.enabled} onChange={(v) => s.update((x) => (x.local_model.enabled = v))} />
                }
              />
              <Row
                id="lm-model"
                label="Model"
                hint={installed.length ? "Models installed in Ollama. Bigger models miss fewer names but answer slower." : "Ollama lists no installed models. Install one with: ollama pull qwen2.5:3b"}
                control={
                  <Select id="lm-model" label="Model" value={d.local_model.model} onChange={(v) => s.update((x) => (x.local_model.model = v))} className="w-64">
                    {models.map((m) => (
                      <option key={m.name} value={m.name}>
                        {m.name}
                        {m.size ? ` · ${m.params ?? fmtSize(m.size)}` : " (not installed)"}
                      </option>
                    ))}
                  </Select>
                }
              />
              <Row
                id="lm-url"
                label="Endpoint"
                hint="An OpenAI-compatible chat endpoint on this machine."
                control={
                  <input
                    id="lm-url"
                    value={d.local_model.url}
                    onChange={(e) => s.update((x) => (x.local_model.url = e.target.value))}
                    className={`${inputClass} w-[25rem] max-w-full font-mono text-[12px]`}
                    spellCheck={false}
                  />
                }
              />
              <Row
                id="lm-timeout"
                label="Timeout"
                hint="Seconds to wait for the model per chunk before the request is refused."
                control={
                  <div className="flex items-center gap-2">
                    <input
                      id="lm-timeout"
                      type="number"
                      min={5}
                      max={600}
                      value={d.local_model.timeout}
                      onChange={(e) => s.update((x) => (x.local_model.timeout = Math.max(5, Math.min(600, Number(e.target.value) || 5))))}
                      className={`${inputClass} w-20 text-right tabular`}
                    />
                    <span className="text-[12px] text-faint">s</span>
                  </div>
                }
              />
            </div>
          </Section>

          <Section title="Extra secret sources" description="Every value in these .env files (or folders holding them) is always masked, in addition to the identity folders.">
            <TagInput mono label="Extra .env paths" values={d.env_paths} placeholder="~/code/acme/.env" onChange={(v) => s.update((x) => (x.env_paths = v))} />
          </Section>
        </div>
      )}
      <SaveBar s={s} />
    </>
  );
}
