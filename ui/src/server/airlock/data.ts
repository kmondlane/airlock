import "server-only";

import { existsSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

import { AUDIT_PATH, LEDGER_PATH, UI_STATE_PATH } from "./paths";

/** One line of audit.jsonl. It never holds raw values: counts and placeholder names only. */
export type AuditEntry = {
  id: string;
  ts: number;
  path: string;
  identity: string;
  redacted: Record<string, number>;
  placeholders: string[];
  imagesDropped: number;
  localModel: boolean;
  /** ok, unsure, failed or off; null in entries written before airlock 0.2 */
  localModelStatus: string | null;
  blocked: string | null;
  /** monitor mode: the request went out unchanged; wouldBlock says what enforce mode would have done */
  monitor: boolean;
  wouldBlock: string | null;
};

let cache: { size: number; mtime: number; entries: AuditEntry[] } | null = null;

export function readAudit(): AuditEntry[] {
  if (!existsSync(AUDIT_PATH)) return [];
  const st = statSync(AUDIT_PATH);
  if (cache && cache.size === st.size && cache.mtime === st.mtimeMs) return cache.entries;
  const entries: AuditEntry[] = [];
  readFileSync(AUDIT_PATH, "utf8")
    .split("\n")
    .forEach((line, i) => {
      if (!line.trim()) return;
      try {
        const e = JSON.parse(line) as Record<string, unknown>;
        entries.push({
          id: `${i}-${e.ts as number}`,
          ts: Number(e.ts) || 0,
          path: String(e.path ?? ""),
          identity: String(e.identity ?? "unknown"),
          redacted: (e.redacted as Record<string, number>) ?? {},
          placeholders: (e.placeholders as string[]) ?? [],
          imagesDropped: Number(e.images_dropped) || 0,
          localModel: Boolean(e.local_model),
          localModelStatus: typeof e.local_model_status === "string" ? e.local_model_status : null,
          blocked: (e.blocked as string | null) ?? null,
          monitor: e.mode === "monitor",
          wouldBlock: typeof e.would_block === "string" ? e.would_block : null,
        });
      } catch {
        // a half-written last line while the proxy appends: skip it
      }
    });
  entries.reverse(); // newest first
  cache = { size: st.size, mtime: st.mtimeMs, entries };
  return entries;
}

function withLedger<T>(fallback: T, fn: (db: DatabaseSync) => T): T {
  if (!existsSync(LEDGER_PATH)) return fallback;
  const db = new DatabaseSync(LEDGER_PATH, { readOnly: true });
  try {
    return fn(db);
  } catch {
    return fallback;
  } finally {
    db.close();
  }
}

export type CrossEvent = {
  id: string;
  ts: number;
  kind: string;
  detail: string;
  from: string;
  to: string;
  via: string;
  action: string;
  acknowledged: boolean;
};

export function readEvents(): CrossEvent[] {
  const acked = new Set(readUiState().acknowledged);
  return withLedger<CrossEvent[]>([], (db) =>
    (db.prepare("SELECT * FROM events ORDER BY ts DESC").all() as Record<string, unknown>[]).map((r) => {
      const id = `${r.ts as number}:${r.detail as string}`;
      return {
        id,
        ts: Number(r.ts),
        kind: String(r.kind),
        detail: String(r.detail),
        from: String(r.from_identity),
        to: String(r.to_identity),
        via: String(r.via),
        action: String(r.action),
        acknowledged: acked.has(id),
      };
    }),
  );
}

export type SharedDetail = { fp: string; type: string; seenIn: string[]; first: number; last: number };

export function readShared(): SharedDetail[] {
  return withLedger<SharedDetail[]>([], (db) =>
    (
      db
        .prepare(`SELECT fp, type, GROUP_CONCAT(identity || ':' || source, '\u0001') AS seen,
                  MIN(first_seen) AS first, MAX(last_seen) AS last FROM entities GROUP BY fp
                  HAVING COUNT(DISTINCT identity) > 1 ORDER BY MAX(last_seen) DESC`)
        .all() as Record<string, unknown>[]
    ).map((r) => ({
      fp: String(r.fp).slice(0, 10),
      type: String(r.type),
      seenIn: String(r.seen).split("\u0001"),
      first: Number(r.first),
      last: Number(r.last),
    })),
  );
}

export function ledgerSummary() {
  return withLedger({ details: 0, passages: 0, byIdentity: {} as Record<string, number> }, (db) => {
    const details = (db.prepare("SELECT COUNT(DISTINCT fp) AS n FROM entities").get() as { n: number }).n;
    const passages = (
      db.prepare("SELECT COUNT(*) AS n FROM shingles WHERE identity != '_common'").get() as { n: number }
    ).n;
    const byIdentity: Record<string, number> = {};
    for (const r of db.prepare("SELECT identity, COUNT(*) AS n FROM entities GROUP BY identity").all() as {
      identity: string;
      n: number;
    }[])
      byIdentity[r.identity] = r.n;
    return { details, passages, byIdentity };
  });
}

type UiState = { acknowledged: string[] };

export function readUiState(): UiState {
  try {
    return { acknowledged: [], ...(JSON.parse(readFileSync(UI_STATE_PATH, "utf8")) as Partial<UiState>) };
  } catch {
    return { acknowledged: [] };
  }
}

export function acknowledge(ids: string[]) {
  const s = readUiState();
  s.acknowledged = [...new Set([...s.acknowledged, ...ids])];
  writeFileSync(UI_STATE_PATH, JSON.stringify(s), "utf8");
}
