"use client";

import { FileText, Upload, X } from "lucide-react";
import { useRef, useState } from "react";

import {
  Button,
  ErrorNote,
  PageHeader,
  Section,
  Segmented,
  Select,
  Toggle,
  cx,
  inputClass,
} from "~/app/_components/ui";
import { api } from "~/trpc/react";

const SOURCES = ["otter", "granola", "fireflies", "notes"];

type Picked = { name: string; text: string };

export function NotesView() {
  const { data: settings } = api.airlock.settings.useQuery();
  const utils = api.useUtils();
  const run = api.airlock.ingest.useMutation({ onSuccess: () => void utils.airlock.invalidate() });
  const identities = Object.keys(settings?.settings.identities ?? {});
  const [identity, setIdentity] = useState("");
  const [source, setSource] = useState("otter");
  const [mode, setMode] = useState<"files" | "paste">("files");
  const [files, setFiles] = useState<Picked[]>([]);
  const [pasted, setPasted] = useState("");
  const [llm, setLlm] = useState(false);
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const ident = identity || identities[0] || "";

  const pick = async (list: FileList | null) => {
    if (!list) return;
    const read = await Promise.all([...list].map(async (f) => ({ name: f.name, text: await f.text() })));
    setFiles((prev) => [...prev, ...read.filter((r) => !prev.some((p) => p.name === r.name))]);
  };

  const payload = mode === "files" ? files : pasted.trim() ? [{ name: `pasted-${source}.txt`, text: pasted }] : [];

  return (
    <>
      <PageHeader
        title="Note imports"
        description="Import exports from meeting note takers. airlock remembers them as hashes under an identity, then flags passages or details that also show up under another identity."
      />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]">
        <Section title="Import">
          <div className="flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="flex flex-col gap-1.5 text-[12px] font-medium">
                These notes belong to
                <Select label="Identity" value={ident} onChange={setIdentity}>
                  {identities.map((i) => (
                    <option key={i} value={i}>
                      {i}
                    </option>
                  ))}
                </Select>
              </label>
              <label className="flex flex-col gap-1.5 text-[12px] font-medium">
                From
                <input list="sources" value={source} onChange={(e) => setSource(e.target.value)} className={inputClass} />
                <datalist id="sources">
                  {SOURCES.map((s) => (
                    <option key={s} value={s} />
                  ))}
                </datalist>
              </label>
            </div>

            <Segmented
              label="Input"
              value={mode}
              onChange={setMode}
              options={[
                { value: "files", label: "Files" },
                { value: "paste", label: "Paste text" },
              ]}
            />

            {mode === "files" ? (
              <div>
                <button
                  type="button"
                  onClick={() => input.current?.click()}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDrag(true);
                  }}
                  onDragLeave={() => setDrag(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDrag(false);
                    void pick(e.dataTransfer.files);
                  }}
                  className={cx(
                    "flex w-full flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-4 py-8 text-center transition-colors",
                    drag ? "border-accent bg-accent-soft" : "border-line-strong hover:border-faint hover:bg-hover/40",
                  )}
                >
                  <Upload className="size-5 text-faint" />
                  <span className="text-[13px] font-medium">Drop transcript exports here, or choose files</span>
                  <span className="text-[12px] text-faint">.txt, .md, .vtt, .srt. Read in this browser and passed to airlock locally.</span>
                </button>
                <input ref={input} type="file" multiple accept=".txt,.md,.vtt,.srt,.json,text/*" className="hidden" onChange={(e) => void pick(e.target.files)} />
                {files.length > 0 && (
                  <ul className="mt-3 divide-y divide-line rounded-md border border-line">
                    {files.map((f) => (
                      <li key={f.name} className="flex items-center gap-2.5 px-3 py-2 text-[12px]">
                        <FileText className="size-3.5 text-faint" />
                        <span className="truncate">{f.name}</span>
                        <span className="ml-auto text-faint tabular">{(f.text.length / 1000).toFixed(1)}k chars</span>
                        <button
                          type="button"
                          aria-label={`Remove ${f.name}`}
                          onClick={() => setFiles(files.filter((x) => x.name !== f.name))}
                          className="rounded p-0.5 text-faint hover:bg-hover hover:text-text"
                        >
                          <X className="size-3.5" />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ) : (
              <textarea
                aria-label="Note text"
                value={pasted}
                onChange={(e) => setPasted(e.target.value)}
                rows={10}
                placeholder="Paste a transcript or meeting notes…"
                className={`${inputClass} h-auto py-2 leading-relaxed`}
              />
            )}

            <label className="flex items-center gap-3 text-[12px]">
              <Toggle checked={llm} onChange={setLlm} label="Also check with the local model" />
              <span>
                Also check with the local model <span className="text-faint">(slower; catches names the rules miss)</span>
              </span>
            </label>

            <div className="flex items-center gap-3">
              <Button
                variant="primary"
                busy={run.isPending}
                disabled={!payload.length || !ident || !source.trim()}
                onClick={() => run.mutate({ identity: ident, source: source.trim(), llm, files: payload })}
              >
                Import {payload.length > 1 ? `${payload.length} files` : ""}
              </Button>
              {run.isPending && <span className="text-[12px] text-muted">Hashing passages and checking for crossings…</span>}
            </div>
            {run.error && <ErrorNote>{run.error.message}</ErrorNote>}
          </div>
        </Section>

        <Section title="Result" description="What airlock found in the imported notes.">
          {run.data ? (
            <pre className="whitespace-pre-wrap font-mono text-[12px] leading-relaxed text-text">{run.data.output}</pre>
          ) : (
            <p className="text-[12px] leading-relaxed text-muted">
              Nothing imported yet. The text itself isn't kept: airlock stores keyed hashes of 8-word passages and of the private details it finds, under the identity you pick. Crossings show up on the Crossings page.
            </p>
          )}
        </Section>
      </div>
    </>
  );
}
