"use client";

import { Loader2, X } from "lucide-react";
import { type ButtonHTMLAttributes, type KeyboardEvent, type ReactNode, useEffect, useState } from "react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

// ------------------------------------------------------------------ time
export function useNow(ms = 1000) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now() / 1000), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

export function ago(ts: number, now: number) {
  const s = Math.max(0, Math.round(now - ts));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86_400)}d ago`;
}

/** Date and time, with the year only when it isn't this one: the audit log is never trimmed. */
export function stamp(ts: number) {
  const d = new Date(ts * 1000);
  return d.toLocaleString([], {
    year: d.getFullYear() === new Date().getFullYear() ? undefined : "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function Time({ ts, now }: { ts: number; now: number }) {
  return (
    <time dateTime={new Date(ts * 1000).toISOString()} title={stamp(ts)} className="tabular">
      {ago(ts, now)}
    </time>
  );
}

// ------------------------------------------------------------------ identity ink
const INKS = ["#8b7cff", "#22c3b0", "#f08a4b", "#e05fae", "#5fb3f0", "#b5c64a"];
const FIXED: Record<string, string> = { work: "#8b7cff", personal: "#22c3b0" };

export function inkFor(identity: string) {
  if (FIXED[identity]) return FIXED[identity];
  let h = 0;
  for (const c of identity) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return INKS[h % INKS.length]!;
}

export function Identity({ name, className }: { name: string; className?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 font-medium", className)}>
      <span aria-hidden className="size-2 rounded-[2px]" style={{ background: inkFor(name) }} />
      {name}
    </span>
  );
}

// ------------------------------------------------------------------ status
export type Tone = "ok" | "warn" | "danger" | "idle" | "accent";

const TONE: Record<Tone, string> = {
  ok: "text-ok",
  warn: "text-warn",
  danger: "text-danger",
  idle: "text-faint",
  accent: "text-accent",
};

export function Dot({ tone, pulse }: { tone: Tone; pulse?: boolean }) {
  return (
    <span aria-hidden className={cx("relative inline-flex size-2 shrink-0", TONE[tone])}>
      {pulse && <span className="absolute inset-0 rounded-full animate-[pulse-ring_1.8s_ease-out_infinite]" />}
      <span className="relative size-2 rounded-full bg-current" />
    </span>
  );
}

export function Badge({ tone = "idle", children }: { tone?: Tone; children: ReactNode }) {
  const map: Record<Tone, string> = {
    ok: "bg-ok-soft text-ok",
    warn: "bg-warn-soft text-warn",
    danger: "bg-danger-soft text-danger",
    idle: "bg-hover text-muted",
    accent: "bg-accent-soft text-accent",
  };
  return (
    <span className={cx("inline-flex h-5 items-center gap-1 whitespace-nowrap rounded px-1.5 text-[11px] font-medium", map[tone])}>
      {children}
    </span>
  );
}

/** A placeholder as it goes over the wire: the value itself is never on this screen. */
export function Placeholder({ text }: { text: string }) {
  return (
    <code className="rounded border border-line bg-raised px-1.5 py-0.5 font-mono text-[12px] text-muted">{text}</code>
  );
}

export function TypeCounts({ counts, max = 4 }: { counts: Record<string, number>; max?: number }) {
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return <span className="text-faint">nothing</span>;
  const shown = entries.slice(0, max);
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
      {shown.map(([t, n]) => (
        <span key={t} className="inline-flex items-baseline gap-1 font-mono text-[12px]">
          <span className="text-muted">{t}</span>
          <span className="tabular text-text">{n}</span>
        </span>
      ))}
      {entries.length > max && <span className="text-[12px] text-faint">+{entries.length - max}</span>}
    </span>
  );
}

// ------------------------------------------------------------------ controls
type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  size?: "sm" | "md";
  busy?: boolean;
  icon?: ReactNode;
};

export function Button({ variant = "secondary", size = "md", busy, icon, children, className, disabled, ...rest }: BtnProps) {
  const v = {
    primary: "bg-accent-fill text-accent-ink hover:brightness-110 border-transparent",
    secondary: "bg-raised text-text border-line-strong hover:bg-hover",
    ghost: "bg-transparent text-muted border-transparent hover:bg-hover hover:text-text",
    danger: "bg-transparent text-danger border-danger/40 hover:bg-danger-soft",
  }[variant];
  return (
    <button
      type="button"
      disabled={disabled || busy}
      className={cx(
        "inline-flex select-none items-center justify-center gap-1.5 whitespace-nowrap rounded-md border font-medium transition-[background,filter,color] duration-150 disabled:cursor-not-allowed disabled:opacity-50",
        size === "sm" ? "h-7 px-2.5 text-[12px]" : "h-8 px-3 text-[13px]",
        v,
        className,
      )}
      {...rest}
    >
      {busy ? <Loader2 className="size-3.5 animate-spin" /> : icon}
      {children}
    </button>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  id,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: string;
  id?: string;
}) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors duration-200",
        checked ? "border-accent-fill bg-accent-fill" : "border-line-strong bg-hover",
      )}
    >
      <span
        className={cx(
          "inline-block size-3.5 rounded-full bg-white shadow transition-transform duration-200 ease-out-expo",
          checked ? "translate-x-[18px]" : "translate-x-[2px]",
        )}
      />
    </button>
  );
}

export function Segmented<T extends string>({
  value,
  options,
  onChange,
  label,
  id,
}: {
  value: T;
  options: { value: T; label: ReactNode }[];
  onChange: (v: T) => void;
  label: string;
  id?: string;
}) {
  // radio-group keyboard model: one tab stop, arrows move and select
  const move = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = e.key === "ArrowRight" || e.key === "ArrowDown" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 0;
    if (!step) return;
    e.preventDefault();
    const i = (options.findIndex((o) => o.value === value) + step + options.length) % options.length;
    onChange(options[i]!.value);
    (e.currentTarget.children[i] as HTMLElement | undefined)?.focus();
  };
  return (
    <div id={id} role="radiogroup" aria-label={label} onKeyDown={move} className="inline-flex rounded-md border border-line bg-panel p-0.5">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          tabIndex={value === o.value ? 0 : -1}
          onClick={() => onChange(o.value)}
          className={cx(
            "h-6 rounded px-2.5 text-[12px] font-medium transition-colors",
            value === o.value ? "bg-hover text-text shadow-sm" : "text-muted hover:text-text",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

const inputBase =
  "h-8 rounded-md border border-line-strong bg-panel px-2.5 text-[13px] text-text outline-none transition-colors hover:border-faint focus:border-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/35";

export const inputClass = `${inputBase} w-full`;

export function Select({
  value,
  onChange,
  children,
  label,
  className,
  id,
}: {
  value: string;
  onChange: (v: string) => void;
  children: ReactNode;
  label: string;
  className?: string;
  id?: string;
}) {
  return (
    <select id={id} aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className={cx(inputBase, "pr-7", className ?? "w-full")}>
      {children}
    </select>
  );
}

/** A list of strings edited as removable chips plus a text field. */
export function TagInput({
  values,
  onChange,
  placeholder,
  mono,
  label,
  validate,
}: {
  values: string[];
  onChange: (v: string[]) => void;
  placeholder: string;
  mono?: boolean;
  label: string;
  validate?: (v: string) => string | null;
}) {
  const [draft, setDraft] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const add = () => {
    const v = draft.trim();
    if (!v) return;
    const problem = validate?.(v) ?? (values.includes(v) ? "Already in the list." : null);
    if (problem) return setErr(problem);
    onChange([...values, v]);
    setDraft("");
    setErr(null);
  };
  return (
    <div>
      <div className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border border-line-strong bg-panel p-1.5 focus-within:border-accent focus-within:ring-2 focus-within:ring-accent/35">
        {values.map((v) => (
          <span
            key={v}
            className={cx(
              "inline-flex max-w-full items-center gap-1 rounded border border-line bg-raised py-0.5 pl-2 pr-1 text-[12px]",
              mono && "font-mono text-[12px]",
            )}
          >
            <span className="truncate">{v}</span>
            <button
              type="button"
              aria-label={`Remove ${v}`}
              onClick={() => onChange(values.filter((x) => x !== v))}
              className="rounded p-0.5 text-faint hover:bg-hover hover:text-text"
            >
              <X className="size-3" />
            </button>
          </span>
        ))}
        <input
          aria-label={label}
          value={draft}
          onChange={(e) => {
            setDraft(e.target.value);
            setErr(null);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              add();
            } else if (e.key === "Backspace" && !draft && values.length) {
              onChange(values.slice(0, -1));
            }
          }}
          onBlur={add}
          placeholder={values.length ? "" : placeholder}
          className={cx(
            "h-6 min-w-[12ch] flex-1 bg-transparent px-1 text-[13px] outline-none focus-visible:outline-none",
            mono && "font-mono text-[12px]",
          )}
        />
      </div>
      {err && <p className="mt-1 text-[12px] text-danger">{err}</p>}
    </div>
  );
}

// ------------------------------------------------------------------ layout
export function PageHeader({ title, description, actions }: { title: string; description?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-[20px] font-semibold tracking-[-0.01em] text-text">{title}</h1>
        {description && <p className="mt-1 max-w-[70ch] text-[13px] text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Section({
  title,
  description,
  actions,
  children,
  className,
  flush,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  flush?: boolean;
}) {
  return (
    <section className={cx("overflow-hidden rounded-lg border border-line bg-panel", className)}>
      <div className="flex items-center justify-between gap-3 border-b border-line px-4 py-3">
        <div className="min-w-0">
          <h2 className="text-[13px] font-semibold text-text">{title}</h2>
          {description && <p className="mt-0.5 text-[12px] text-faint">{description}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
      <div className={flush ? "" : "p-4"}>{children}</div>
    </section>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      {icon && <div className="mb-3 text-faint">{icon}</div>}
      <p className="text-[13px] font-medium text-text">{title}</p>
      {children && <div className="mt-1 max-w-[52ch] text-[12px] text-muted">{children}</div>}
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="rounded-md border border-danger/30 bg-danger-soft px-3 py-2 text-[12px] text-danger whitespace-pre-wrap">
      {children}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <code className="rounded border border-line bg-raised px-1.5 py-0.5 font-mono text-[12px] text-text">{children}</code>;
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-pulse rounded bg-hover", className)} />;
}
