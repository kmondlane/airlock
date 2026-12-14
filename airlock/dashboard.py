"""`airlock dashboard`: a local page with what airlock did, read from the audit log and ledger.

It never shows private values: the audit log holds counts and placeholders only, and the ledger
holds fingerprints. It listens on 127.0.0.1 and answers only requests addressed to that host,
so a web page you visit can't read it through DNS rebinding.
"""
from __future__ import annotations

import html
import json
import sys
import time
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from . import __version__
from .ledger import Ledger


def read_audit(home: Path, since: float = 0) -> list[dict]:
    p = home / "audit.jsonl"
    if not p.exists():
        return []
    out = []
    with open(p, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("ts", 0) >= since:
                out.append(e)
    return out


def _reason_kind(reason: str) -> str:
    r = reason.lower()
    if "local model" in r and "unsure" in r:
        return "local model unsure"
    if "local model" in r:
        return "local model down"
    if "personal session" in r or "work session" in r or "identity" in r:
        return "cross-identity"
    if "unknown path" in r:
        return "unknown API path"
    if "filter error" in r:
        return "filter error"
    return "other"


def summarize(home: Path, days: float = 7) -> dict:
    since = time.time() - days * 86400
    entries = read_audit(home, since)
    blocked = [e for e in entries if e.get("blocked")]
    masked: Counter = Counter()
    for e in entries:
        for typ, n in (e.get("redacted") or {}).items():
            masked[typ] += n
    status: Counter = Counter()
    for e in entries:
        s = e.get("local_model_status")
        if s is None:  # entries written before local_model_status existed
            s = "ok" if e.get("local_model") else "off"
        status[s] += 1
    by_identity: Counter = Counter(e.get("identity") or "?" for e in entries)
    monitored = [e for e in entries if e.get("mode") == "monitor"]
    would = [e for e in monitored if e.get("would_block")]
    ledger = Ledger(home)
    try:
        flags = ledger.events(since)
        shared = ledger.shared_entities()
    finally:
        ledger.close()
    return {
        "version": __version__,
        "days": days,
        "requests": len(entries),
        "sent": len(entries) - len(blocked),
        "blocked": len(blocked),
        "blocked_by_kind": dict(Counter(_reason_kind(e["blocked"]) for e in blocked)),
        "masked_by_type": dict(masked.most_common()),
        "images_dropped": sum(e.get("images_dropped") or 0 for e in entries),
        "local_model_status": dict(status),
        "by_identity": dict(by_identity),
        "recent_blocks": [{"ts": e["ts"], "identity": e.get("identity"), "reason": e["blocked"]}
                          for e in blocked[-20:]][::-1],
        "flags": [{k: f[k] for k in ("ts", "from_identity", "to_identity", "via", "action", "detail")}
                  for f in flags[-50:]][::-1],
        "shared_count": len(shared),
        "monitor": {"requests": len(monitored), "would_block": len(would),
                    "would_block_by_kind": dict(Counter(_reason_kind(e["would_block"]) for e in would)),
                    "recent": [{"ts": e["ts"], "identity": e.get("identity"), "reason": e["would_block"]}
                               for e in would[-20:]][::-1]},
    }


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%b %d %H:%M")


def _table(headers: list[str], rows: list[list[str]], empty: str) -> str:
    if not rows:
        return f'<p class="muted">{html.escape(empty)}</p>'
    head = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render(s: dict) -> str:
    st = s["local_model_status"]
    checked = st.get("ok", 0)
    model_line = (f"{checked} of {s['requests']} requests checked by the local model and found sure"
                  if s["requests"] else "no requests yet")
    tiles = [("Requests", s["requests"]), ("Sent", s["sent"]), ("Blocked", s["blocked"]),
             ("Cross-identity flags", len(s["flags"])), ("Details seen in 2+ identities", s["shared_count"])]
    tile_html = "".join(f'<div class="tile"><div class="n">{n}</div><div class="l">{html.escape(l)}</div></div>'
                        for l, n in tiles)
    masked = _table(["Type", "Masked"], [[t, n] for t, n in s["masked_by_type"].items()], "Nothing masked yet.")
    kinds = _table(["Why", "Requests"], [[k, n] for k, n in s["blocked_by_kind"].items()], "Nothing blocked.")
    status = _table(["Local model", "Requests"], [[k, n] for k, n in sorted(st.items())], "No requests yet.")
    idents = _table(["Identity", "Requests"], [[k, n] for k, n in s["by_identity"].items()], "No requests yet.")
    blocks = _table(["When", "Identity", "Reason"],
                    [[_when(b["ts"]), b["identity"] or "", b["reason"][:160]] for b in s["recent_blocks"]],
                    "Nothing blocked.")
    flags = _table(["When", "From", "To", "Via", "Action", "Detail"],
                   [[_when(f["ts"]), f["from_identity"], f["to_identity"], f["via"], f["action"], f["detail"]]
                    for f in s["flags"]], "Nothing crossed over.")
    mon = s.get("monitor") or {}
    monitor_html = ""
    if mon.get("requests"):
        rows = [[_when(b["ts"]), b["identity"] or "", b["reason"][:160]] for b in mon["recent"]]
        monitor_html = (f'<h2>Monitor mode</h2><p>{mon["requests"]} request(s) went out unchanged in monitor mode. '
                        f'{mon["would_block"]} would have been blocked; the masked counts above are what '
                        'would have been masked.</p>'
                        + _table(["When", "Identity", "Would block because"], rows, "Nothing would have been blocked."))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="10">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>airlock</title>
<style>
:root {{ color-scheme: light dark; --muted: #777; --line: #8884; }}
body {{ font: 15px/1.45 system-ui, sans-serif; max-width: 1000px; margin: 2rem auto; padding: 0 1rem; }}
h1 {{ font-size: 1.4rem; margin: 0 }} h2 {{ font-size: 1.05rem; margin: 2rem 0 .5rem }}
.muted {{ color: var(--muted) }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: .75rem; margin-top: 1.25rem }}
.tile {{ border: 1px solid var(--line); border-radius: 8px; padding: .75rem 1rem }}
.n {{ font-size: 1.8rem; font-weight: 600 }} .l {{ color: var(--muted); font-size: .85rem }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1.5rem }}
table {{ border-collapse: collapse; width: 100% }}
th, td {{ text-align: left; padding: .35rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top }}
th {{ font-weight: 600; font-size: .85rem }}
</style></head><body>
<h1>airlock</h1>
<p class="muted">Last {s['days']:g} days. {html.escape(model_line)}. No private values are shown here.
Refreshes every 10 seconds. airlock {html.escape(s['version'])}.</p>
<div class="tiles">{tile_html}</div>
{monitor_html}
<div class="grid">
<div><h2>Masked before sending</h2>{masked}</div>
<div><h2>Why requests were blocked</h2>{kinds}</div>
<div><h2>Local model</h2>{status}</div>
<div><h2>By identity</h2>{idents}</div>
</div>
<h2>Recent blocks</h2>{blocks}
<h2>Cross-identity flags</h2>{flags}
</body></html>"""


def make_handler(home: Path, port: int, days: float):
    allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "airlock-dashboard"

        def log_message(self, *a):
            pass

        def _send(self, status: int, ctype: str, body: bytes):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.headers.get("Host", "") not in allowed:
                return self._send(403, "text/plain", b"airlock dashboard: wrong host")
            path = self.path.split("?", 1)[0]
            if path == "/api/summary":
                return self._send(200, "application/json", json.dumps(summarize(home, days)).encode())
            if path == "/":
                return self._send(200, "text/html; charset=utf-8", render(summarize(home, days)).encode())
            return self._send(404, "text/plain", b"not found")

    return Handler


def serve(home: Path, port: int, days: float, open_browser: bool) -> None:
    from .proxy import _Server
    srv = _Server(("127.0.0.1", port), make_handler(home, port, days))
    url = f"http://127.0.0.1:{port}/"
    print(f"airlock: dashboard at {url} (Ctrl-C to stop)", file=sys.stderr, flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
