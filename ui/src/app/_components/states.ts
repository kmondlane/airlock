/**
 * What the dashboard says about the proxy and the local model. One place, so the overview and the
 * sidebar never disagree, and so the wording follows the real policy (npm test checks it).
 */

export type Tone = "ok" | "warn" | "danger" | "idle";

export type ModelInput = {
  enabled: boolean;
  up: boolean;
  hasModel: boolean;
  loaded: boolean;
  model: string;
  base: string;
  failClosed: boolean;
  /** the running proxy is in monitor mode: requests go out unchanged whatever the model does */
  monitor?: boolean;
};

export type ModelState = {
  tone: Tone;
  /** a word or two for the big label */
  state: string;
  /** a few words for the sidebar */
  short: string;
  /** one or two sentences: what it means for requests, and what to do */
  note: string;
  /** a command to copy, when one fixes it */
  command: string | null;
};

export function modelState(m: ModelInput): ModelState {
  if (!m.enabled)
    return {
      tone: "warn",
      state: "Off",
      short: "off, names not looked for",
      note: "Rules only: keys, passwords, emails, .env values and the names you listed. Other names, addresses and personal details aren't looked for, so they can go out.",
      command: null,
    };
  if (!m.up)
    return {
      tone: "danger",
      state: "Unreachable",
      short: "Ollama not running",
      note: m.monitor
        ? `Ollama isn't answering at ${m.base}. In monitor mode requests still go out unchanged, but the log can't show what the model would catch. Start the Ollama app, or run the command below.`
        : m.failClosed
          ? `Ollama isn't answering at ${m.base}, so every request is refused until it is. Start the Ollama app, or run the command below.`
          : `Ollama isn't answering at ${m.base}, so requests go out with rules only (the policy fails open). Start the Ollama app, or run the command below.`,
      command: "ollama serve",
    };
  if (!m.hasModel)
    return {
      tone: "warn",
      state: "Not installed",
      short: `${m.model} not installed`,
      note: m.monitor
        ? "Ollama is running but the model isn't downloaded. In monitor mode requests still go out unchanged."
        : m.failClosed
          ? "Ollama is running but the model isn't downloaded, so every request is refused until it is."
          : "Ollama is running but the model isn't downloaded, so requests go out with rules only.",
      command: `ollama pull ${m.model}`,
    };
  if (m.loaded)
    return {
      tone: "ok",
      state: "Loaded",
      short: `${m.model} loaded`,
      note: "In memory, so the first request won't wait for it to load.",
      command: null,
    };
  return {
    tone: "idle",
    state: "Ready",
    short: `${m.model} loads on first use`,
    note: "Installed. Ollama loads it on the first request, or load it now.",
    command: null,
  };
}

export type ProxyInput = {
  up: boolean;
  managed: boolean;
  canStart: boolean;
  root: string;
  port?: number;
  foreign?: boolean;
  mode?: "enforce" | "monitor" | null;
  /** open `airlock run` sessions while it is down; null or missing when unknown */
  runs?: number | null;
};

/** The proxy's state in a word and its tone: red only when something needs it and can't reach it. */
export function proxyLook(p: ProxyInput): { tone: Tone; label: string } {
  if (p.foreign) return { tone: "warn", label: "Port in use" };
  if (p.up) return p.mode === "monitor" ? { tone: "warn", label: "Monitoring" } : { tone: "ok", label: "Running" };
  if (p.runs === 0) return { tone: "idle", label: "Off" };
  return { tone: "danger", label: "Stopped" };
}

/** The sentence under the proxy's state. */
export function proxyNote(p: ProxyInput, started: string): string {
  if (p.foreign)
    return `Something that isn't airlock (or is an older airlock) is listening on port ${p.port ?? 8787}. Close that program, or run airlock on another port (serve --port N, and AIRLOCK_PORT=N for this dashboard).`;
  if (p.up && p.mode === "monitor")
    return 'Monitor mode: requests go out unchanged, and airlock only logs what it would have masked or blocked. To protect requests, restart it in enforce mode: no --monitor flag, and "mode": "enforce" in config.json.';
  if (p.up)
    return p.managed
      ? `Started from this dashboard${started ? ` ${started}` : ""}.`
      : "Started outside the dashboard. Stop or restart it from its own terminal.";
  if (p.runs === 0)
    return "No airlock run session is open, so nothing needs it now. airlock run starts it for its session and stops it afterwards; start it here if you point Claude Code at airlock yourself.";
  if (!p.canStart)
    return `The dashboard can't start it: there is no airlock package at ${p.root}. Set AIRLOCK_ROOT to the airlock folder and restart the dashboard, or start the proxy yourself with the command below.`;
  if (p.runs)
    return `${p.runs} airlock run session${p.runs === 1 ? " needs" : "s need"} it and can't reach Anthropic until it runs. Nothing is sent unfiltered.`;
  return "Claude Code sessions routed through airlock can't reach Anthropic until it runs. Nothing is sent unfiltered.";
}

/** Settings, under "Fail closed". `onUnsure` is on_model_unsure in config.json, which has its own rule. */
export function failClosedHint(onUnsure: "allow" | "block"): string {
  return (
    "If the local model is down or too slow, refuse the request instead of sending it with rules only. " +
    (onUnsure === "block"
      ? 'If it answers but isn\'t sure, the request is always refused, because on_model_unsure is "block" in config.json.'
      : 'If it answers but isn\'t sure, the request is still sent, with everything that was found masked. To refuse those too, set "on_model_unsure": "block" in config.json.')
  );
}

export type RequestInput = {
  blocked: string | null;
  monitor: boolean;
  wouldBlock: string | null;
  localModel: boolean;
  localModelStatus: string | null;
};

/** How one audit-log entry reads in the request lists. */
export function requestOutcome(r: RequestInput): { label: string; tone: Tone; sentAs: string; checkedBy: string } {
  const checkedBy =
    r.localModelStatus === "unsure"
      ? "Rules and the local model, which was unsure"
      : r.localModelStatus === "failed"
        ? "Rules only: the local model failed"
        : r.localModel || r.localModelStatus === "ok"
          ? "Rules and the local model"
          : "Rules only";
  if (r.blocked) return { label: "Blocked", tone: "danger", sentAs: "Not sent", checkedBy };
  if (r.monitor)
    return {
      label: r.wouldBlock ? "Would block" : "Sent unchanged",
      tone: "warn",
      sentAs: "Would have been sent as",
      checkedBy,
    };
  return { label: "Sent", tone: "ok", sentAs: "Sent as", checkedBy };
}
