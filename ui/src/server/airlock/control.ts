import "server-only";

import { execFile, spawn } from "node:child_process";
import { createHmac, randomUUID } from "node:crypto";
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { readSettings } from "./config";
import {
  HOME,
  PROXY_LOG_PATH,
  PROXY_STATE_PATH,
  PROXY_TOKEN_PATH,
  REPO_ROOT,
  RUN_LOG_PATH,
  configArgs,
  hasPackage,
  python,
  pythonEnv,
} from "./paths";

const run = promisify(execFile);

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** A TCP connect only: whatever listens there may not be airlock. */
export function portOpen(port: number, host = "127.0.0.1", timeout = 600): Promise<boolean> {
  return new Promise((resolve) => {
    const s = net.connect({ port, host });
    const done = (v: boolean) => {
      s.destroy();
      resolve(v);
    };
    s.setTimeout(timeout, () => done(false));
    s.once("connect", () => done(true));
    s.once("error", () => done(false));
  });
}

/**
 * What the dashboard remembers about the proxy it started. There is no process id in it on
 * purpose: once a proxy is gone, the system gives its id to some other program.
 */
type Managed = { instance: string; port: number; upstream: string; startedAt: number };

function managed(): Managed | null {
  try {
    const m = JSON.parse(readFileSync(PROXY_STATE_PATH, "utf8")) as Managed;
    return typeof m.instance === "string" && m.instance ? m : null;
  } catch {
    return null;
  }
}

function getJson(port: number, url: string, headers: Record<string, string> = {}): Promise<Record<string, unknown> | null> {
  return new Promise((resolve) => {
    const req = http.get({ host: "127.0.0.1", port, path: url, headers, agent: false, timeout: 2000 }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (d: string) => {
        text += d;
        if (text.length > 10_000) req.destroy(); // not airlock
      });
      res.on("close", () => {
        try {
          const v = JSON.parse(text) as unknown;
          resolve(v && typeof v === "object" ? (v as Record<string, unknown>) : null);
        } catch {
          resolve(null);
        }
      });
    });
    req.on("timeout", () => req.destroy());
    req.on("error", () => resolve(null));
  });
}

/**
 * /airlock/health of whatever listens on the port: its JSON, null when it answered with something
 * that isn't JSON (or refused the connection), or "silent" when it gave no answer in time. A busy or
 * slow airlock is silent, not "something else", so it is never reported as another program.
 */
function health(port: number): Promise<Record<string, unknown> | null | "silent"> {
  return new Promise((resolve) => {
    let timedOut = false;
    const req = http.get({ host: "127.0.0.1", port, path: "/airlock/health", agent: false, timeout: 2000 }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (d: string) => {
        text += d;
        if (text.length > 10_000) req.destroy(); // not airlock
      });
      res.on("close", () => {
        try {
          const v = JSON.parse(text) as unknown;
          resolve(v && typeof v === "object" ? (v as Record<string, unknown>) : null);
        } catch {
          resolve(timedOut ? "silent" : null);
        }
      });
    });
    req.on("timeout", () => {
      timedOut = true;
      req.destroy();
    });
    req.on("error", () => resolve(timedOut ? "silent" : null));
  });
}

/** The process id of the proxy we started, as told by that proxy itself, or null if it isn't there. */
async function runningPid(m: Managed): Promise<number | null> {
  let token: string;
  try {
    token = readFileSync(PROXY_TOKEN_PATH, "utf8").trim();
  } catch {
    return null;
  }
  // like `airlock run`: don't show the token to a program that can't prove it has it (hello_proof in airlock/proxy.py)
  const nonce = randomUUID();
  const proof = createHmac("sha256", token).update(`airlock hello ${m.port} ${nonce}`).digest("hex");
  if ((await getJson(m.port, "/_airlock/hello", { "x-airlock-nonce": nonce }))?.proof !== proof) return null;
  const r = await getJson(m.port, "/_airlock/check", { "x-airlock-token": token });
  return r?.instance === m.instance && Number.isInteger(r.pid) && (r.pid as number) > 0 ? (r.pid as number) : null;
}

/**
 * How many `airlock run` sessions are open on this port: each writes ~/.airlock/runs/<pid>.json
 * while its command runs (see airlock/runs.py). A file whose process is gone doesn't count; the
 * Python side removes it. A reused process id can count a closed session, which only means the
 * dashboard warns as it would without these files.
 */
export function openRuns(port: number): number {
  const dir = path.join(HOME, "runs");
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".json"));
  } catch {
    return 0;
  }
  let n = 0;
  for (const name of names) {
    try {
      const r = JSON.parse(readFileSync(path.join(dir, name), "utf8")) as { pid?: unknown; port?: unknown };
      if (r.port !== port || !Number.isInteger(r.pid) || (r.pid as number) <= 0) continue;
      try {
        process.kill(r.pid as number, 0); // signal 0 only asks whether the process exists
        n++;
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "EPERM") n++; // it exists, it just isn't ours
      }
    } catch {
      // being written, or not a marker: skip it
    }
  }
  return n;
}

export async function proxyStatus(port = 8787) {
  const m = managed();
  const pid = m && (await runningPid(m));
  const mine = pid ? m : null;
  const p = mine?.port ?? port;
  const up = mine ? true : await portOpen(p);
  // what the running proxy says about itself (no token needed); null if it isn't airlock
  const h = up ? await health(p) : null;
  const said = h === "silent" ? null : h;
  const running =
    said?.app === "airlock"
      ? {
          mode: said.mode === "monitor" ? ("monitor" as const) : ("enforce" as const),
          failClosed: said.fail_closed !== false,
          version: typeof said.version === "string" ? said.version : null,
          // serve --no-llm runs rules only whatever the file says; null from airlocks that don't say
          localModel: "local_model" in said ? said.local_model !== null : null,
        }
      : null;
  return {
    up,
    /** something listens on the port, but it isn't airlock */
    // a silent port is most likely a busy airlock: say nothing rather than "close that program"
    foreign: up && !mine && h !== "silent" && running === null,
    running,
    port: p,
    managed: Boolean(mine),
    upstream: mine?.upstream ?? null,
    startedAt: mine?.startedAt ?? null,
    pid: pid ?? null,
    canStart: hasPackage(),
    /** `airlock run` sessions open on this port while it is down: the ones that need it */
    runs: up ? null : openRuns(p),
  };
}

export async function startProxy(port: number, upstream: string) {
  if (!hasPackage()) throw new Error(`No airlock package at ${REPO_ROOT}. Set AIRLOCK_ROOT.`);
  if (await portOpen(port)) {
    throw new Error(`Port ${port} is already in use. If another airlock is running there, stop it from its terminal.`);
  }
  mkdirSync(HOME, { recursive: true });
  const log = openSync(PROXY_LOG_PATH, "a");
  const py = python();
  const state: Managed = { instance: randomUUID(), port, upstream, startedAt: Date.now() / 1000 };
  const child = spawn(
    py.cmd,
    [...py.args, "-m", "airlock", ...configArgs(), "serve", "--port", String(port), "--upstream", upstream],
    { cwd: REPO_ROOT, env: { ...pythonEnv(), AIRLOCK_INSTANCE: state.instance }, detached: true, stdio: ["ignore", log, log], windowsHide: true },
  );
  child.unref();
  if (!child.pid) throw new Error(`Could not start ${py.cmd}. Is Python 3.10+ installed?`);
  writeFileSync(PROXY_STATE_PATH, JSON.stringify(state));
  // it first looks for .env files, which takes a while in big folders
  for (let i = 0; i < 160; i++) {
    if (await runningPid(state)) return proxyStatus(port);
    if (child.exitCode !== null || child.signalCode !== null) break;
    await sleep(250);
  }
  throw new Error(`The proxy did not start. Last log lines:\n${tail(PROXY_LOG_PATH, 8).join("\n")}`);
}

export async function stopProxy() {
  const m = managed();
  if (!m) throw new Error("This dashboard did not start the running proxy. Stop it from its own terminal.");
  const pid = await runningPid(m);
  if (pid) {
    if (process.platform === "win32") {
      await run("taskkill", ["/PID", String(pid), "/T", "/F"]).catch(() => undefined);
    } else {
      process.kill(pid, "SIGTERM");
    }
    for (let i = 0; i < 20 && (await portOpen(m.port)); i++) await sleep(100);
    if (await portOpen(m.port)) throw new Error(`The proxy on port ${m.port} did not stop. Close it from its terminal or Task Manager.`);
  } else if (await portOpen(m.port)) {
    throw new Error(`What runs on port ${m.port} isn't the proxy this dashboard started, or it doesn't answer. Stop it from its own terminal.`);
  }
  rmSync(PROXY_STATE_PATH, { force: true });
  return proxyStatus(m.port);
}

const LOG_TAIL = 64_000;

/** The last lines of a log. These files only ever grow, so just their end is read. */
function tail(file: string, lines: number): string[] {
  let fd: number;
  try {
    fd = openSync(file, "r");
  } catch {
    return [];
  }
  try {
    const from = Math.max(0, statSync(file).size - LOG_TAIL);
    const buf = Buffer.alloc(LOG_TAIL);
    let text = buf.toString("utf8", 0, readSync(fd, buf, 0, LOG_TAIL, from));
    if (from > 0) text = text.slice(text.indexOf("\n") + 1); // it starts in the middle of a line
    // eslint-disable-next-line no-control-regex
    return text.replace(/\x1b\[[0-9;]*m/g, "").split(/\r?\n/).filter(Boolean).slice(-lines);
  } finally {
    closeSync(fd);
  }
}

/** "dashboard": proxies started from here. "run": proxies `airlock run` started for a session. */
export type LogSource = "dashboard" | "run";

const LOGS: Record<LogSource, string> = { dashboard: PROXY_LOG_PATH, run: RUN_LOG_PATH };

/** One of the two logs: the one asked for, else the one written to last. `sources`: the ones that exist. */
export function proxyLogs(want?: LogSource, lines = 300): { source: LogSource; sources: LogSource[]; lines: string[] } {
  const written = (s: LogSource) => statSync(LOGS[s], { throwIfNoEntry: false })?.mtimeMs ?? -1;
  const sources = (Object.keys(LOGS) as LogSource[]).filter((s) => written(s) >= 0);
  const newest = [...sources].sort((a, b) => written(b) - written(a))[0];
  const source = want ?? newest ?? "dashboard";
  return { source, sources, lines: tail(LOGS[source], lines) };
}

// ------------------------------------------------------------------ Ollama
function ollamaBase() {
  const u = new URL(readSettings().settings.local_model.url);
  return `${u.protocol}//${u.host}`;
}

async function ollama<T>(p: string, init?: RequestInit, timeout = 3000): Promise<T> {
  const r = await fetch(ollamaBase() + p, { ...init, signal: AbortSignal.timeout(timeout) });
  if (!r.ok) throw new Error(`Ollama ${p}: ${r.status} ${await r.text()}`);
  return (await r.json()) as T;
}

export async function ollamaStatus() {
  const model = readSettings().settings.local_model.model;
  try {
    const [tags, ps] = await Promise.all([
      ollama<{ models: { name: string; size: number; details?: { parameter_size?: string } }[] }>("/api/tags"),
      ollama<{ models: { name: string; size_vram?: number; expires_at?: string }[] }>("/api/ps"),
    ]);
    return {
      up: true,
      base: ollamaBase(),
      model,
      installed: tags.models.map((m) => ({ name: m.name, size: m.size, params: m.details?.parameter_size ?? null })),
      hasModel: tags.models.some((m) => m.name === model || m.name === `${model}:latest`),
      loaded: ps.models.map((m) => ({ name: m.name, expiresAt: m.expires_at ?? null })),
      error: null as string | null,
    };
  } catch (e) {
    return {
      up: false,
      base: ollamaBase(),
      model,
      installed: [],
      hasModel: false,
      loaded: [],
      error: (e as Error).message,
    };
  }
}

/** keep_alive "30m" loads the model into memory; 0 unloads it. */
export async function ollamaSetLoaded(model: string, load: boolean) {
  await ollama("/api/generate", { method: "POST", body: JSON.stringify({ model, keep_alive: load ? "30m" : 0 }) }, 120_000);
  return ollamaStatus();
}

// ------------------------------------------------------------------ ingest
export async function ingest(identity: string, source: string, files: { name: string; text: string }[], llm: boolean) {
  if (!hasPackage()) throw new Error(`No airlock package at ${REPO_ROOT}. Set AIRLOCK_ROOT.`);
  const dir = mkdtempSync(path.join(os.tmpdir(), "airlock-ingest-"));
  try {
    const paths = files.map((f, i) => {
      const safe = path.basename(f.name).replace(/[^\w.-]+/g, "_") || `note-${i}.txt`;
      const p = path.join(dir, safe);
      writeFileSync(p, f.text, "utf8");
      return p;
    });
    const py = python();
    const args = [...py.args, "-m", "airlock", ...configArgs(), "ingest", "--identity", identity, "--source", source];
    if (llm) args.push("--llm");
    const { stdout, stderr } = await run(py.cmd, [...args, ...paths], {
      cwd: REPO_ROOT,
      env: pythonEnv(),
      timeout: 300_000,
      windowsHide: true,
    });
    // temp paths mean nothing to the user: show the original names
    let out = `${stdout}${stderr}`.replace(/\x1b\[[0-9;]*m/g, "");
    paths.forEach((p, i) => (out = out.split(p).join(files[i]!.name)));
    return out.trim();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
