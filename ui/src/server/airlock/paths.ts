import "server-only";

import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";

function expand(p: string) {
  return p.startsWith("~") ? path.join(os.homedir(), p.slice(1)) : p;
}

/** ~/.airlock, or AIRLOCK_HOME: the same rule the Python side uses. */
export const HOME = path.resolve(expand(process.env.AIRLOCK_HOME ?? "~/.airlock"));

/** The config the dashboard edits. AIRLOCK_CONFIG wins, else the proxy's default. */
export const CONFIG_PATH = path.resolve(expand(process.env.AIRLOCK_CONFIG ?? path.join(HOME, "config.json")));

export const AUDIT_PATH = path.join(HOME, "audit.jsonl");
export const LEDGER_PATH = path.join(HOME, "ledger.db");
export const UI_STATE_PATH = path.join(HOME, "ui-state.json");
export const PROXY_STATE_PATH = path.join(HOME, "ui-proxy.json");
export const PROXY_TOKEN_PATH = path.join(HOME, "token");
/** The log of proxies started from this dashboard. */
export const PROXY_LOG_PATH = path.join(HOME, "ui-proxy.log");
/** The log of proxies that `airlock run` started for a session (see _start_proxy in airlock/__main__.py). */
export const RUN_LOG_PATH = path.join(HOME, "serve.log");

/** The airlock repo (holds the `airlock` package). The dashboard lives in <repo>/ui. */
export const REPO_ROOT = path.resolve(process.env.AIRLOCK_ROOT ?? path.join(process.cwd(), ".."));

export function hasPackage() {
  return existsSync(path.join(REPO_ROOT, "airlock", "__main__.py"));
}

/** How to start Python: the `py` launcher on Windows, python3 elsewhere. */
export function python(): { cmd: string; args: string[] } {
  if (process.env.AIRLOCK_PYTHON) return { cmd: process.env.AIRLOCK_PYTHON, args: [] };
  if (process.platform === "win32") return { cmd: "py", args: ["-3"] };
  return { cmd: "python3", args: [] };
}

export function pythonEnv(): NodeJS.ProcessEnv {
  const sep = process.platform === "win32" ? ";" : ":";
  return {
    ...process.env,
    AIRLOCK_HOME: HOME,
    PYTHONPATH: [REPO_ROOT, process.env.PYTHONPATH].filter(Boolean).join(sep),
    PYTHONUTF8: "1",
  };
}

/** Extra CLI args so every airlock command sees the same config file the dashboard edits. */
export function configArgs(): string[] {
  return process.env.AIRLOCK_CONFIG ? ["--config", CONFIG_PATH] : [];
}
