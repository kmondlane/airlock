"""Provenance ledger: which identity each private detail and passage was seen in.

Stores only keyed hashes (HMAC-SHA256 with a local key), never the raw values,
so the ledger itself is not a second copy of your secrets. Used to flag
cross-contamination between identities (work vs personal), live and afterwards.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

from . import osutil

SHINGLE_WORDS = 8
_WORD = re.compile(r"[a-z0-9@._'\-]+")
# harness-generated wrappers (Claude Code): not the user's own context
_REMINDER = re.compile(r"<(system-reminder|tools-used-before-summary|command-[a-z-]+|local-command-[a-z-]+)>.*?</\1>", re.S)


# the Read tool's "   12<tab>": the same passage must match with and without them
_LINE_NUMBER = re.compile(r"^[ \t]*\d+(?:\t|→)", re.M)
_PENDING_DAYS = 30
_KEY_BYTES = 32


def without_added_reminders(text: str) -> str:
    """A tool result without the reminders at its very end, where Claude Code adds its own. They are the
    same words in every session. Tags anywhere else are part of the file or page."""
    start, end = "<system-reminder>", "</system-reminder>"
    n = len(text)
    while True:
        k = n
        while k and text[k - 1].isspace():
            k -= 1
        i = text.rfind(start, 0, k) if text.endswith(end, 0, k) else -1
        if i < 0:
            return text[:n]
        n = i


def _key(home: Path) -> bytes:
    kf = home / "key"
    key = osutil.shared_secret(kf, lambda: os.urandom(_KEY_BYTES), lambda b: len(b) >= _KEY_BYTES)
    if key is None:  # a new key here would quietly stop matching everything recorded so far
        raise SystemExit(f"airlock: {kf} is damaged. Restore it from a backup if you have one. Otherwise delete it "
                         f"and {home / 'ledger.db'}, then restart airlock: it forgets what each identity has seen.")
    return key


class Ledger:
    def __init__(self, home: Path):
        self.home = home
        self.key = _key(home)
        self.db = sqlite3.connect(home / "ledger.db", check_same_thread=False)
        self.lock = threading.Lock()
        with self.lock:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS entities (fp TEXT, type TEXT, identity TEXT, source TEXT,
                first_seen REAL, last_seen REAL, hits INTEGER, PRIMARY KEY (fp, identity));
            CREATE TABLE IF NOT EXISTS shingles (h TEXT, identity TEXT, source TEXT, first_seen REAL,
                PRIMARY KEY (h, identity));
            CREATE TABLE IF NOT EXISTS events (ts REAL, kind TEXT, detail TEXT, from_identity TEXT,
                to_identity TEXT, via TEXT, action TEXT);
            CREATE TABLE IF NOT EXISTS allowed (h TEXT, id TEXT, kind TEXT, ts REAL, PRIMARY KEY (h, id));
            CREATE TABLE IF NOT EXISTS flagged_passages (h TEXT, id TEXT, ts REAL, PRIMARY KEY (h, id));
            """)
            self.db.commit()

    # -- fingerprints
    def fp(self, value: str) -> str:
        return hmac.new(self.key, value.strip().lower().encode(), hashlib.sha256).hexdigest()[:24]

    def shingles(self, text: str, tool_result: bool = False) -> set[str]:
        text = without_added_reminders(text) if tool_result else _REMINDER.sub(" ", text)
        words = _WORD.findall(_LINE_NUMBER.sub("", text).lower())
        out = set()
        for i in range(0, max(0, len(words) - SHINGLE_WORDS + 1)):
            g = " ".join(words[i:i + SHINGLE_WORDS])
            out.add(hmac.new(self.key, g.encode(), hashlib.sha256).hexdigest()[:16])
        return out

    # -- queries and records
    def entity_owners(self, fp: str, exclude: str) -> list[str]:
        with self.lock:
            rows = self.db.execute("SELECT identity FROM entities WHERE fp=? AND identity!=?",
                                   (fp, exclude)).fetchall()
        return [r[0] for r in rows]

    def record_entity(self, fp: str, typ: str, identity: str, source: str) -> None:
        now = time.time()
        with self.lock:
            self.db.execute("""INSERT INTO entities VALUES (?,?,?,?,?,?,1)
                ON CONFLICT(fp, identity) DO UPDATE SET last_seen=excluded.last_seen, hits=hits+1""",
                            (fp, typ, identity, source, now, now))
            self.db.commit()

    def shingle_overlap(self, hs: set[str], exclude: str) -> dict[str, int]:
        if not hs:
            return {}
        counts: dict[str, int] = {}
        hl = list(hs)
        with self.lock:
            for i in range(0, len(hl), 500):
                part = hl[i:i + 500]
                q = (f"SELECT identity, COUNT(*) FROM shingles WHERE identity NOT IN (?, '_common') "
                     f"AND h IN ({','.join('?' * len(part))}) "
                     f"AND h NOT IN (SELECT h FROM shingles WHERE identity='_common') "
                     f"AND h NOT IN (SELECT h FROM allowed) GROUP BY identity")
                for ident, n in self.db.execute(q, [exclude, *part]):
                    counts[ident] = counts.get(ident, 0) + n
        return counts

    # -- exceptions: what the user said may be in every identity (`airlock allow-crossing`)
    def passage_id(self, hs: set[str]) -> str:
        return "p" + hashlib.sha256("".join(sorted(hs)).encode()).hexdigest()[:10]

    def flag_passage(self, hs: set[str], other: str) -> str:
        """Remember which hashes were flagged, so the user can allow them by a short id."""
        now, hl, found = time.time(), list(hs), set()
        with self.lock:
            for i in range(0, len(hl), 500):
                part = hl[i:i + 500]
                found.update(r[0] for r in self.db.execute(
                    f"SELECT h FROM shingles WHERE identity=? AND h IN ({','.join('?' * len(part))}) "
                    "AND h NOT IN (SELECT h FROM allowed)", [other, *part]))
            pid = self.passage_id(found)
            self.db.execute("DELETE FROM flagged_passages WHERE ts<?", (now - _PENDING_DAYS * 86400,))
            self.db.executemany("INSERT OR REPLACE INTO flagged_passages VALUES (?,?,?)",
                                [(h, pid, now) for h in found])
            self.db.commit()
        return pid

    def flagged(self, id_: str) -> tuple[str, set[str]] | None:
        """(kind, hashes) for an id shown in a block message or report."""
        table, col = ("flagged_passages", "id") if id_.startswith("p") else ("entities", "substr(fp, 1, 10)")
        what = "h" if id_.startswith("p") else "fp"
        with self.lock:
            rows = self.db.execute(f"SELECT DISTINCT {what} FROM {table} WHERE {col}=?", (id_,)).fetchall()
        return ("passage" if id_.startswith("p") else "detail", {r[0] for r in rows}) if rows else None

    def allow(self, id_: str, kind: str, hs: set[str]) -> None:
        now = time.time()
        with self.lock:
            self.db.executemany("INSERT OR REPLACE INTO allowed VALUES (?,?,?,?)", [(h, id_, kind, now) for h in hs])
            self.db.commit()

    def disallow(self, id_: str) -> bool:
        with self.lock:
            n = self.db.execute("DELETE FROM allowed WHERE id=?", (id_,)).rowcount
            self.db.commit()
        return n > 0

    def is_allowed(self, h: str) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM allowed WHERE h=?", (h,)).fetchone() is not None

    def allowed(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id, kind, COUNT(*), MAX(ts) FROM allowed GROUP BY id ORDER BY 4").fetchall()
        return [{"id": r[0], "kind": r[1], "size": r[2], "ts": r[3]} for r in rows]

    def record_shingles(self, hs: set[str], identity: str, source: str) -> None:
        now = time.time()
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO shingles VALUES (?,?,?,?)",
                                [(h, identity, source, now) for h in hs])
            self.db.commit()

    def add_event(self, kind: str, detail: str, from_identity: str, to_identity: str, via: str, action: str) -> None:
        with self.lock:
            self.db.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)",
                            (time.time(), kind, detail, from_identity, to_identity, via, action))
            self.db.commit()

    def events(self, since: float = 0) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM events WHERE ts>=? ORDER BY ts", (since,)).fetchall()
        keys = ["ts", "kind", "detail", "from_identity", "to_identity", "via", "action"]
        return [dict(zip(keys, r)) for r in rows]

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def shared_entities(self) -> list[dict]:
        """Every fingerprint seen under more than one identity, for the after-the-fact review."""
        with self.lock:
            rows = self.db.execute("""SELECT fp, type, GROUP_CONCAT(identity || ':' || source, ', '),
                MIN(first_seen), MAX(last_seen) FROM entities GROUP BY fp HAVING COUNT(DISTINCT identity) > 1
                ORDER BY MAX(last_seen) DESC""").fetchall()
        return [{"fp": r[0], "type": r[1], "seen_in": r[2], "first": r[3], "last": r[4]} for r in rows]


def append_audit(home: Path, entry: dict) -> None:
    with osutil.open_append(home / "audit.jsonl") as f:
        f.write((json.dumps(entry) + "\n").encode())
