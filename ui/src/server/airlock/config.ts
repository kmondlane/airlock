import "server-only";

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";

import { CONFIG_PATH } from "./paths";

/** Mirrors DEFAULT_CONFIG in airlock/config.py. */
export const DEFAULTS = {
  default_identity: "personal",
  identities: {
    work: { paths: [] as string[], denylist: [] as string[], accounts: [] as string[] },
    personal: { paths: [] as string[], denylist: [] as string[], accounts: [] as string[] },
  },
  local_model: {
    enabled: true,
    url: "http://127.0.0.1:11434/v1/chat/completions",
    model: "qwen2.5:3b",
    timeout: 90,
  },
  fail_closed: true,
  on_cross_identity: "block" as "block" | "warn",
  allow_images: false,
  env_paths: [] as string[],
  shingle_threshold: 5,
  desktop_notifications: true,
};

const list = z.array(z.string().trim().min(1)).default([]);

export const identitySchema = z.object({ paths: list, denylist: list, accounts: list });

export const settingsSchema = z.object({
  default_identity: z.string().min(1),
  identities: z.record(z.string().regex(/^[A-Za-z0-9_-]{1,32}$/, "letters, digits, - and _ only"), identitySchema),
  local_model: z.object({
    enabled: z.boolean(),
    url: z.string().url(),
    model: z.string().min(1),
    timeout: z.number().int().min(5).max(600),
  }),
  fail_closed: z.boolean(),
  on_cross_identity: z.enum(["block", "warn"]),
  allow_images: z.boolean(),
  env_paths: list,
  shingle_threshold: z.number().int().min(1).max(100),
  desktop_notifications: z.boolean(),
});

export type Settings = z.infer<typeof settingsSchema>;

function raw(): Record<string, unknown> {
  if (!existsSync(CONFIG_PATH)) return {};
  const text = readFileSync(CONFIG_PATH, "utf8").replace(/^﻿/, "");
  const r: unknown = JSON.parse(text);
  if (typeof r !== "object" || r === null || Array.isArray(r)) throw new Error("it must hold a JSON object");
  return r as Record<string, unknown>;
}

function merge(r: Record<string, unknown>) {
  const lm = { ...DEFAULTS.local_model, ...((r.local_model as object) ?? {}) };
  return settingsSchema.safeParse({ ...DEFAULTS, ...r, local_model: lm });
}

function problem(error: z.ZodError) {
  return error.issues.map((i) => `${i.path.join(".") || "config"}: ${i.message}`).join("; ");
}

/** The same rule as Engine.spans: only "block" refuses, anything else sends. Not editable here. */
export type OnModelUnsure = "allow" | "block";

export function readSettings(): {
  settings: Settings;
  onModelUnsure: OnModelUnsure;
  path: string;
  exists: boolean;
  error: string | null;
} {
  let r: Record<string, unknown> = {};
  let error: string | null = null;
  try {
    r = raw();
  } catch (e) {
    error = `Could not read ${CONFIG_PATH}: ${(e as Error).message}`;
  }
  const parsed = merge(r);
  return {
    settings: parsed.success ? parsed.data : (settingsSchema.parse({ ...DEFAULTS }) as Settings),
    onModelUnsure: r.on_model_unsure === "block" ? "block" : "allow",
    path: CONFIG_PATH,
    exists: existsSync(CONFIG_PATH),
    error: error ?? (parsed.success ? null : `The dashboard can't read ${CONFIG_PATH} (${problem(parsed.error)}). Fix it there; nothing can be saved until then.`),
  };
}

/** Writes the known keys and keeps any others (rehydrate_tools and future settings). */
export function writeSettings(s: Settings) {
  if (!s.identities[s.default_identity]) throw new Error("The default identity must be one of the identities.");
  const host = new URL(s.local_model.url).hostname;
  const r = raw();
  // readSettings shows defaults for a file it can't read: saving those would erase the user's identities
  const current = merge(r);
  if (!current.success) {
    throw new Error(`Not saved: the dashboard can't read ${CONFIG_PATH} (${problem(current.error)}). Fix it there first.`);
  }
  const allowRemote = (r.local_model as { allow_remote?: boolean } | undefined)?.allow_remote === true;
  if (!["127.0.0.1", "localhost", "::1", "[::1]"].includes(host) && !allowRemote) {
    throw new Error("The local model must run on this machine (127.0.0.1 or localhost).");
  }
  const out = { ...r, ...s, local_model: { ...((r.local_model as object) ?? {}), ...s.local_model } };
  mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  const tmp = `${CONFIG_PATH}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(out, null, 2)}\n`, "utf8");
  renameSync(tmp, CONFIG_PATH);
}
