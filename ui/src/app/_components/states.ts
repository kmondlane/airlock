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
      short: "off (rules only)",
      note: "Rules only. Names and other context the rules can't know are not caught.",
      command: null,
    };
  if (!m.up)
    return {
      tone: "danger",
      state: "Unreachable",
      short: "Ollama not running",
      note: m.failClosed
        ? `Ollama isn't answering at ${m.base}, so every request is refused until it is. Start the Ollama app, or run the command below.`
        : `Ollama isn't answering at ${m.base}, so requests go out with rules only (the policy fails open). Start the Ollama app, or run the command below.`,
      command: "ollama serve",
    };
  if (!m.hasModel)
    return {
      tone: "warn",
      state: "Not installed",
      short: `${m.model} not installed`,
      note: m.failClosed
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

export type ProxyInput = { up: boolean; managed: boolean; canStart: boolean; root: string };

/** The sentence under the proxy's state. */
export function proxyNote(p: ProxyInput, started: string): string {
  if (p.up)
    return p.managed
      ? `Started from this dashboard${started ? ` ${started}` : ""}.`
      : "Started outside the dashboard. Stop or restart it from its own terminal.";
  if (!p.canStart)
    return `The dashboard can't start it: there is no airlock package at ${p.root}. Set AIRLOCK_ROOT to the airlock folder and restart the dashboard, or start the proxy yourself with the command below.`;
  return "Claude Code sessions routed through airlock can't reach Anthropic until it runs. Nothing is sent unfiltered.";
}
