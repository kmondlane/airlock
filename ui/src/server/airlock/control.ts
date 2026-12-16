import "server-only";

import { execFile, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { readSettings } from "./config";
import {
  HOME,
  PROXY_LOG_PATH,
  PROXY_STATE_PATH,
  REPO_ROOT,
  configArgs,
  hasPackage,
  python,
  pythonEnv,
} from "./paths";

const run = promisify(execFile);

/** A TCP connect only: an HTTP request to the proxy would be forwarded to Anthropic. */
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

type Managed = { pid: number; port: number; upstream: string; startedAt: number };

function managed(): Managed | null {
  try {
    return JSON.parse(readFileSync(PROXY_STATE_PATH, "utf8")) as Managed;
  } catch {
    return null;
  }
}

function alive(pid: number) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export async function proxyStatus(port = 8787) {
  const m = managed();
  const mine = m && alive(m.pid) ? m : null;
  const p = mine?.port ?? port;
  const up = await portOpen(p);
  return {
    up,
    port: p,
    managed: Boolean(mine && up),
    upstream: mine?.upstream ?? null,
    startedAt: mine?.startedAt ?? null,
    pid: mine?.pid ?? null,
    canStart: hasPackage(),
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
  const child = spawn(
    py.cmd,
    [...py.args, "-m", "airlock", ...configArgs(), "serve", "--port", String(port), "--upstream", upstream],
    { cwd: REPO_ROOT, env: pythonEnv(), detached: true, stdio: ["ignore", log, log], windowsHide: true },
  );
  child.unref();
  if (!child.pid) throw new Error(`Could not start ${py.cmd}. Is Python 3.10+ installed?`);
  writeFileSync(
    PROXY_STATE_PATH,
    JSON.stringify({ pid: child.pid, port, upstream, startedAt: Date.now() / 1000 } satisfies Managed),
  );
  for (let i = 0; i < 40; i++) {
    if (await portOpen(port)) return proxyStatus(port);
    if (!alive(child.pid)) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`The proxy did not start. Last log lines:\n${proxyLog(8).join("\n")}`);
}

export async function stopProxy() {
  const m = managed();
  if (!m) throw new Error("This dashboard did not start the running proxy. Stop it from its own terminal.");
  if (alive(m.pid)) {
    if (process.platform === "win32") {
      await run("taskkill", ["/PID", String(m.pid), "/T", "/F"]).catch(() => undefined);
    } else {
      try {
        process.kill(-m.pid, "SIGTERM"); // the whole process group: detached spawn leads one
      } catch {
        process.kill(m.pid, "SIGTERM");
      }
    }
  }
  rmSync(PROXY_STATE_PATH, { force: true });
  return proxyStatus(m.port);
}

export function proxyLog(lines = 200): string[] {
  if (!existsSync(PROXY_LOG_PATH)) return [];
  const size = statSync(PROXY_LOG_PATH).size;
  const text = readFileSync(PROXY_LOG_PATH, "utf8").slice(Math.max(0, size - 64_000));
  // eslint-disable-next-line no-control-regex
  return text.replace(/\x1b\[[0-9;]*m/g, "").split(/\r?\n/).filter(Boolean).slice(-lines);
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
