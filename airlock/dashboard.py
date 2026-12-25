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
from .config import RULES_ONLY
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
    # what happened to requests the local model failed on: refused, sent with rules only (the
    # policy failed open), or sent unchanged because the proxy only monitored
    failed = [e for e in entries if e.get("local_model_status") == "failed"]
    model_failed = {"refused": sum(1 for e in failed if e.get("blocked")),
                    "monitor": sum(1 for e in failed if not e.get("blocked") and e.get("mode") == "monitor")}
    model_failed["rules_only"] = len(failed) - model_failed["refused"] - model_failed["monitor"]
    by_identity: Counter = Counter(e.get("identity") or "?" for e in entries)
    # a monitoring proxy still refuses what it can't pass on (no token, unknown path): not "sent unchanged"
    monitored = [e for e in entries if e.get("mode") == "monitor" and not e.get("blocked")]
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
        "local_model_failed": model_failed,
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


def proxy_state(port: int, home: Path | None = None) -> dict:
    """What listens on the proxy port: nothing, airlock (with its mode), something else, or
    something that didn't answer in time ("airlock": None). Asks /airlock/health, which needs no
    token and holds nothing private. When nothing listens and `home` is given, "runs" counts the
    `airlock run` sessions open on that port: the ones that need it."""
    import http.client
    import socket
    try:  # on Windows a refused connection can take a couple of seconds, and ends in a timeout
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
    except OSError:
        if home is None:
            return {"port": port, "up": False}
        from .runs import open_runs
        return {"port": port, "up": False, "runs": len(open_runs(home, port))}
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
    conn.sock = sock
    sock.settimeout(1.5)
    try:
        conn.request("GET", "/airlock/health")
        out = json.loads(conn.getresponse().read(10_000))
    except TimeoutError:  # most likely an airlock too busy to answer: don't call it another program
        return {"port": port, "up": True, "airlock": None}
    except (OSError, ValueError, http.client.HTTPException):
        return {"port": port, "up": True, "airlock": False}
    finally:
        conn.close()
    if not isinstance(out, dict) or out.get("app") != "airlock":
        return {"port": port, "up": True, "airlock": False}
    return {"port": port, "up": True, "airlock": True, "mode": out.get("mode", "enforce"),
            "local_model": out.get("local_model"), "fail_closed": out.get("fail_closed", True)}


# the same words the T3 dashboard in ui/ uses for the local model's verdict on a request
MODEL_STATUS = {"ok": "checked, sure", "unsure": "checked, unsure", "failed": "failed", "off": "off (rules only)"}


def _notices(s: dict, proxy: dict | None) -> list[tuple[str, str]]:
    """(tone, html) lines at the top of the page: what is wrong now, and what to do."""
    out = []
    if proxy is not None:
        port = proxy["port"]
        runs = proxy.get("runs")
        if not proxy["up"] and runs:
            out.append(("danger", f"The proxy isn't running on 127.0.0.1:{port}, and {runs} <code>airlock run</code> "
                        f"session(s) need it. They can't reach Anthropic until it runs; nothing is sent "
                        f"unfiltered. Start it with <code>airlock serve --port {port}</code>."))
        elif not proxy["up"] and runs == 0:
            out.append(("info", f"The proxy isn't running on 127.0.0.1:{port}, and no <code>airlock run</code> "
                        "session is open, so nothing needs it now. <code>airlock run --identity work -- claude"
                        "</code> starts it for its session and stops it afterwards. If you point Claude Code "
                        "at airlock yourself, start it with <code>airlock serve</code>."))
        elif not proxy["up"]:  # sessions unknown
            out.append(("danger", f"The proxy isn't running on 127.0.0.1:{port}. Claude Code sessions routed "
                        "through airlock can't reach Anthropic until it runs; nothing is sent unfiltered. "
                        "Start it with <code>airlock serve</code>, or let <code>airlock run --identity work "
                        "-- claude</code> start it for one session."))
        elif proxy.get("airlock") is False:
            out.append(("warn", f"Something that isn't airlock (or is an older airlock) is listening on port "
                        f"{port}. Close that program, or run airlock on another port with "
                        "<code>airlock serve --port N</code> and <code>airlock dashboard --proxy-port N</code>."))
        elif proxy.get("mode") == "monitor":
            out.append(("warn", "The proxy is in monitor mode: requests go out unchanged, and airlock only logs "
                        "what it would have masked or blocked. To protect requests, restart it without "
                        "<code>--monitor</code> and with <code>\"mode\": \"enforce\"</code> in config.json."))
        if proxy.get("airlock") and "local_model" in proxy and not proxy["local_model"]:
            out.append(("warn", f"The proxy is rules only, without the local model. {html.escape(RULES_ONLY)}."))
    failed = s["local_model_status"].get("failed", 0)
    if failed:
        how = s.get("local_model_failed") or {}
        parts = [f"{n} {what}" for n, what in (
            (how.get("refused", 0), "refused"),
            (how.get("rules_only", 0), "sent with rules only (the policy fails open)"),
            (how.get("monitor", 0), "sent unchanged in monitor mode, so the log can't show what the model "
                                    "would have caught in them"),
        ) if n]
        what = ("; ".join(parts) if parts else "refused, or sent with rules only if the policy fails open")
        out.append(("warn", f"The local model failed on {failed} request(s) in this period: {what}. Run "
                    "<code>airlock doctor</code> to see whether Ollama is up and the model is installed."))
    return out


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%b %d %H:%M")


def _table(caption: str, headers: list[str], rows: list[list[str]], empty: str) -> str:
    title = f"<h2>{html.escape(caption)}</h2>"
    if not rows:
        return f'{title}<p class="muted">{html.escape(empty)}</p>'
    head = "".join(f'<th scope="col">{html.escape(h)}</th>' for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"{title}<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render(s: dict, proxy: dict | None = None, refresh: bool = True) -> str:
    st = s["local_model_status"]
    checked = st.get("ok", 0)
    period = f"Last {s['days']:g} days."
    model_line = (f"{checked} of {s['requests']} requests checked by the local model and found sure."
                  if s["requests"] else "")
    # the same names as the T3 dashboard in ui/
    tiles = [("Requests", s["requests"]), ("Sent", s["sent"]), ("Blocked", s["blocked"]),
             ("Crossings", len(s["flags"])), ("Details seen under more than one identity", s["shared_count"])]
    tile_html = "".join(f'<div class="tile"><dt>{html.escape(l)}</dt><dd>{n}</dd></div>' for l, n in tiles)
    notices = "".join(f'<p class="notice {tone}" role="status">{text}</p>' for tone, text in _notices(s, proxy))
    if s["requests"]:
        masked = _table("Masked before sending", ["Type", "Masked"],
                        [[t, n] for t, n in s["masked_by_type"].items()], "Nothing masked yet.")
        kinds = _table("Why requests were blocked", ["Why", "Requests"],
                       [[k, n] for k, n in s["blocked_by_kind"].items()], "Nothing blocked.")
        status = _table("Local model", ["Verdict", "Requests"],
                        [[MODEL_STATUS.get(k, k), n] for k, n in sorted(st.items())], "No requests yet.")
        idents = _table("By identity", ["Identity", "Requests"],
                        [[k if k != "?" else "unknown", n] for k, n in s["by_identity"].items()], "No requests yet.")
        breakdown = f'<div class="grid"><div>{masked}</div><div>{kinds}</div><div>{status}</div><div>{idents}</div></div>'
    else:
        breakdown = ('<div class="empty"><h2>No requests yet</h2><p>Start Claude Code through airlock and its '
                     'requests show up here:</p>'
                     '<p><code>airlock run --identity work -- claude</code></p>'
                     '<p class="muted">On Windows, from the airlock folder: '
                     '<code>bin\\airlock.cmd run --identity work -- claude</code></p></div>')
    blocks = _table("Recent blocks", ["When", "Identity", "Reason"],
                    [[_when(b["ts"]), b["identity"] or "unknown", b["reason"][:160]] for b in s["recent_blocks"]],
                    "Nothing blocked.")
    flags = _table("Crossings", ["When", "From", "To", "Via", "Action", "Detail"],
                   [[_when(f["ts"]), f["from_identity"], f["to_identity"], f["via"], f["action"], f["detail"]]
                    for f in s["flags"]], "No crossings: work and personal have stayed apart.")
    mon = s.get("monitor") or {}
    monitor_html = ""
    if mon.get("requests"):
        rows = [[_when(b["ts"]), b["identity"] or "unknown", b["reason"][:160]] for b in mon["recent"]]
        monitor_html = (f'<section><h2>Monitor mode</h2><p>{mon["requests"]} request(s) went out unchanged in '
                        f'monitor mode. {mon["would_block"]} would have been blocked; the masked counts below are '
                        'what would have been masked.</p>'
                        + _table("Would have been blocked", ["When", "Identity", "Why"], rows,
                                 "Nothing would have been blocked.") + "</section>")
    meta_refresh = '<meta http-equiv="refresh" content="10">' if refresh else ""
    refresh_line = ('Refreshes every 10 seconds (<a href="/?refresh=0">pause</a>).' if refresh
                    else 'Not refreshing (<a href="/">resume</a>).')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">{meta_refresh}
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>airlock</title>
<style>
:root {{ color-scheme: light dark; --muted: #6b7280; --line: #8884; --warn: #8f5a00; --danger: #d1242f; }}
@media (prefers-color-scheme: dark) {{ :root {{ --muted: #a1aab5; --warn: #e2a93b; --danger: #ff5d55; }} }}
body {{ font: 15px/1.45 system-ui, sans-serif; max-width: 1000px; margin: 2rem auto; padding: 0 1rem; }}
h1 {{ font-size: 1.4rem; margin: 0 }} h2 {{ font-size: 1.05rem; margin: 2rem 0 .5rem }}
a {{ color: inherit }}
code {{ font: .9em ui-monospace, monospace; padding: .05rem .3rem; border: 1px solid var(--line); border-radius: 4px }}
.muted {{ color: var(--muted) }}
.notice {{ border: 1px solid currentColor; border-radius: 8px; padding: .6rem .9rem; margin: 1rem 0 0 }}
.notice.warn {{ color: var(--warn) }} .notice.danger {{ color: var(--danger) }}
.notice.info {{ color: var(--muted) }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: .75rem; margin: 1.25rem 0 0 }}
.tile {{ border: 1px solid var(--line); border-radius: 8px; padding: .75rem 1rem; display: flex; flex-direction: column-reverse }}
.tile dd {{ margin: 0; font-size: 1.8rem; font-weight: 600 }} .tile dt {{ color: var(--muted); font-size: .85rem }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1.5rem }}
.empty {{ border: 1px dashed var(--line); border-radius: 8px; padding: .25rem 1rem 1rem; margin-top: 1.5rem }}
table {{ border-collapse: collapse; width: 100% }}
th, td {{ text-align: left; padding: .35rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top }}
th {{ font-weight: 600; font-size: .85rem }}
</style></head><body><main>
<h1>airlock</h1>
<p class="muted">{" ".join(x for x in (period, html.escape(model_line)) if x)} No private values are shown here.
{refresh_line} airlock {html.escape(s['version'])}.</p>
{notices}
<dl class="tiles">{tile_html}</dl>
{monitor_html}
{breakdown}
{blocks}
{flags}
</main></body></html>"""


def make_handler(home: Path, port: int, days: float, proxy_port: int | None = 8787):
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
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                proxy = proxy_state(proxy_port, home) if proxy_port else None
                page = render(summarize(home, days), proxy, refresh="refresh=0" not in query.split("&"))
                return self._send(200, "text/html; charset=utf-8", page.encode())
            return self._send(404, "text/plain", b"not found")

    return Handler


def serve(home: Path, port: int, days: float, open_browser: bool, proxy_port: int | None = 8787) -> None:
    from .proxy import _Server
    Ledger(home).close()  # a damaged key stops here with a reason, not on every page
    try:
        srv = _Server(("127.0.0.1", port), make_handler(home, port, days, proxy_port))
    except OSError as e:
        sys.exit(f"airlock: can't open the dashboard on port {port} ({e.strerror or e}). It may already be "
                 f"running: open http://127.0.0.1:{port}/ or pick another port with --port.")
    url = f"http://127.0.0.1:{port}/"
    print(f"airlock: dashboard at {url} (Ctrl-C to stop)", file=sys.stderr, flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
