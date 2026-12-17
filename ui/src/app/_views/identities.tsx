"use client";

import { Plus, Trash2 } from "lucide-react";
import { useState } from "react";

import { SaveBar, useSettingsDraft } from "~/app/_components/settings-draft";
import {
  Button,
  ErrorNote,
  Identity,
  PageHeader,
  Select,
  Skeleton,
  TagInput,
  inkFor,
  inputClass,
} from "~/app/_components/ui";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function Field({ label, hint, children }: { label: string; hint: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-2 py-4 md:grid-cols-[220px_minmax(0,1fr)] md:gap-6">
      <div>
        <div className="text-[13px] font-medium">{label}</div>
        <p className="mt-0.5 text-[12px] leading-relaxed text-faint">{hint}</p>
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export function IdentitiesView() {
  const s = useSettingsDraft();
  const [newName, setNewName] = useState("");
  const [nameErr, setNameErr] = useState<string | null>(null);
  const d = s.draft;

  const addIdentity = () => {
    const n = newName.trim();
    if (!/^[A-Za-z0-9_-]{1,32}$/.test(n)) return setNameErr("Use letters, digits, - or _ (up to 32).");
    if (d?.identities[n]) return setNameErr("That identity already exists.");
    s.update((x) => (x.identities[n] = { paths: [], denylist: [], accounts: [] }));
    setNewName("");
    setNameErr(null);
  };

  return (
    <>
      <PageHeader
        title="Identities"
        description={<>airlock keeps identities apart. A session's identity comes from <code className="font-mono text-[12px]">--identity</code>, else from the folder Claude Code runs in, else the default. Changes apply when the proxy restarts.</>}
      />
      {s.q.error && <ErrorNote>{s.q.error.message}</ErrorNote>}
      {s.q.data?.error && <div className="mb-4"><ErrorNote>{s.q.data.error}</ErrorNote></div>}
      {s.q.data?.error && !d ? null : !d ? (
        <Skeleton className="h-80 w-full rounded-lg" />
      ) : (
        <div className="flex flex-col gap-4">
          <section className="flex flex-wrap items-center gap-3 rounded-lg border border-line bg-panel px-4 py-3">
            <label htmlFor="default-identity" className="text-[13px] font-medium">
              Default identity
            </label>
            <span className="text-[12px] text-faint">for sessions with no <code className="font-mono">--identity</code> outside every listed folder</span>
            <div className="ml-auto w-48">
              <Select label="Default identity" value={d.default_identity} onChange={(v) => s.update((x) => (x.default_identity = v))}>
                {Object.keys(d.identities).map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </Select>
            </div>
          </section>

          {Object.entries(d.identities).map(([name, ident]) => (
            <section key={name} className="overflow-hidden rounded-lg border border-line bg-panel">
              <div className="flex items-center gap-3 border-b border-line px-4 py-3" style={{ boxShadow: `inset 0 2px 0 ${inkFor(name)}` }}>
                <Identity name={name} className="text-[14px]" />
                {d.default_identity === name && <span className="text-[12px] text-faint">default</span>}
                <Button
                  className="ml-auto"
                  size="sm"
                  variant="ghost"
                  icon={<Trash2 className="size-3.5" />}
                  disabled={Object.keys(d.identities).length <= 1 || d.default_identity === name}
                  title={d.default_identity === name ? "Pick another default identity first" : undefined}
                  onClick={() => s.update((x) => delete x.identities[name])}
                >
                  Remove
                </Button>
              </div>
              <div className="divide-y divide-line px-4">
                <Field label="Folders" hint="Claude Code sessions started inside these folders get this identity.">
                  <TagInput
                    mono
                    label={`${name} folders`}
                    values={ident.paths}
                    placeholder="C:\Users\you\code\acme  or  ~/code/acme"
                    onChange={(v) => s.update((x) => (x.identities[name]!.paths = v))}
                  />
                </Field>
                <Field
                  label="Denylist terms"
                  hint="Always masked, and owned by this identity: seeing one in another identity is a crossing. Clients, projects, codenames."
                >
                  <TagInput
                    label={`${name} denylist`}
                    values={ident.denylist}
                    placeholder="Northwind Health, Project Bluefin…"
                    onChange={(v) => s.update((x) => (x.identities[name]!.denylist = v))}
                  />
                </Field>
                <Field label="Account emails" hint="Your addresses for this identity. Always masked; flagged if they appear elsewhere.">
                  <TagInput
                    mono
                    label={`${name} accounts`}
                    values={ident.accounts}
                    placeholder="me@company.com"
                    validate={(v) => (EMAIL.test(v) ? (ident.accounts.includes(v) ? "Already in the list." : null) : "That doesn't look like an email address.")}
                    onChange={(v) => s.update((x) => (x.identities[name]!.accounts = v))}
                  />
                </Field>
              </div>
            </section>
          ))}

          <section className="rounded-lg border border-dashed border-line-strong px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <input
                aria-label="New identity name"
                value={newName}
                onChange={(e) => {
                  setNewName(e.target.value);
                  setNameErr(null);
                }}
                onKeyDown={(e) => e.key === "Enter" && addIdentity()}
                placeholder="New identity, e.g. client-b"
                className={`${inputClass} max-w-xs`}
              />
              <Button icon={<Plus className="size-3.5" />} onClick={addIdentity} disabled={!newName.trim()}>
                Add identity
              </Button>
            </div>
            {nameErr && <p className="mt-1.5 text-[12px] text-danger">{nameErr}</p>}
          </section>
        </div>
      )}
      <SaveBar s={s} />
    </>
  );
}
