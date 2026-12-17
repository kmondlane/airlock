"""Local HTTP proxy for the Anthropic API. `airlock run -- claude` points Claude Code at it.

Answers hold real values put back, so only sessions airlock started may use it: every
request needs the token from ~/.airlock/token, and nothing a web page sends is accepted.

Fails closed: request bodies on paths it doesn't understand are refused, and a
filter error refuses the request rather than sending it unfiltered.
"""
from __future__ import annotations

import copy
import hmac
import http.client
import json
import os
import socket
import sys
import time
import traceback
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class _Server(ThreadingHTTPServer):
    """Skips the reverse-DNS lookup in HTTPServer.server_bind, which can stall startup for
    half a minute on macOS before the port starts listening."""
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address):
        # Claude Code drops idle keep-alive connections; that's routine, not worth a traceback
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


from urllib.parse import urlparse

from .config import UnknownIdentity
from .engine import Blocked, Ctx, Engine, SSERewriter

FILTERED = ("/v1/messages", "/v1/messages/count_tokens")
HOP = {"host", "content-length", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
       "upgrade", "accept-encoding", "te", "trailer", "x-airlock-identity", "x-airlock-token"}
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def _connect(upstream: str, timeout: float = 600) -> http.client.HTTPConnection:
    u = urlparse(upstream)
    if u.scheme == "http":
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if proxy:
        p = urlparse(proxy)
        conn = http.client.HTTPSConnection(p.hostname, p.port or 443 if p.scheme == "https" else p.port or 80,
                                           timeout=timeout)
        conn.set_tunnel(u.hostname, u.port or 443)
        return conn
    return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout)


def make_handler(engine: Engine, upstream: str, dump_dir: str | None, token: str, host: str = "127.0.0.1"):
    up = urlparse(upstream)
    base_path = up.path.rstrip("/")

    recent: dict[str, float] = {}

    def audit_stranger(headers, path: str, why: str) -> None:
        """Anyone can cause these, so the same reason counts once a minute, and at most 20 reasons."""
        now = time.time()
        for k in [k for k, t in list(recent.items()) if now - t > 60]:
            recent.pop(k, None)
        if why not in recent and len(recent) < 20:
            recent[why] = now
            engine.audit_refusal(headers, None, path, why)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "airlock"

        def log_message(self, fmt, *args):  # quieter default logging
            pass

        def _error(self, status: int, message: str, etype: str = "invalid_request_error"):
            body = json.dumps({"type": "error", "error": {"type": etype, "message": message}}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if self.close_connection:
                self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _refusal(self) -> str | None:
            """Why this caller may not use the proxy, or None. Looks at headers only."""
            # a page whose own domain was pointed at 127.0.0.1 still sends that domain as Host
            name = urlparse("//" + self.headers.get("Host", "")).hostname
            if host in LOOPBACK and name not in LOOPBACK:
                return "this proxy only answers to 127.0.0.1 and localhost"
            # browsers add these to a page's requests; Claude Code doesn't
            if self.headers.get("Origin") is not None or self.headers.get("Sec-Fetch-Site") is not None:
                return "web pages can't use this proxy"
            # no token needed: "is this airlock?" and `airlock doctor`'s health check reveal nothing private
            if self.path.split("?", 1)[0] in ("/_airlock/hello", "/airlock/health"):
                return None
            given = self.headers.get("x-airlock-token", "").encode("latin-1", "replace")
            if not hmac.compare_digest(given, token.encode()):
                return ("this session has no valid airlock token. Start it with: airlock run -- claude "
                        "(with the same AIRLOCK_HOME as the proxy)")
            for identity in self.headers.get_all("x-airlock-identity", []):
                try:
                    engine.cfg.check_identity(identity)
                except UnknownIdentity as e:
                    return str(e)
            return None

        def _admit(self) -> bool:
            try:
                why = self._refusal()
            except ValueError:  # a Host that can't be parsed
                why = "bad Host header"
            if why is None:
                return True
            engine.log(f"airlock: refused {self.command}: {why}")
            audit_stranger(self.headers, self.path.split("?", 1)[0], why)
            left = self._body_length() or 0
            while left > 0:  # take the body, or the caller sees a broken connection instead of the reason
                got = len(self.rfile.read(min(left, 65536)))
                if not got:
                    break
                left -= got
            self.close_connection = True
            self._error(403, f"airlock: {why}. Nothing was sent.", "permission_error")
            return False

        def _body_length(self) -> int | None:
            """The request body's size, or None when it is chunked or its Content-Length is unusable."""
            if self.headers.get("Transfer-Encoding") is not None:
                return None
            sizes = self.headers.get_all("Content-Length", [])
            if not sizes:
                return 0
            if len(set(sizes)) != 1 or not sizes[0].strip().isdigit():
                return None
            return int(sizes[0])

        def _chunk(self, data: bytes):
            if data:
                self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()

        def do_GET(self):
            if not self._admit():
                return
            if self.path.split("?", 1)[0] == "/airlock/health":
                from . import __version__
                lm = engine.lm
                body = json.dumps({"ok": True, "app": "airlock", "version": __version__,
                                   "mode": engine.cfg.raw.get("mode", "enforce"),
                                   "local_model": lm.model if lm else None,
                                   "fail_closed": bool(engine.cfg.fail_closed)}).encode()
            elif self.path.startswith("/_airlock/"):  # asked by `airlock run` and the dashboard, never sent on
                out: dict = {"airlock": True}
                if self.path == "/_airlock/check":
                    # lets the dashboard stop the proxy it started and nothing else
                    out |= {"pid": os.getpid(), "instance": os.environ.get("AIRLOCK_INSTANCE")}
                body = json.dumps(out).encode()
            else:
                body = None
            if body is not None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._forward(None)

        def do_HEAD(self):
            if self._admit():
                self._forward(None)

        def do_POST(self):
            if not self._admit():
                return
            path = self.path.split("?", 1)[0]
            n = self._body_length()
            if n is None:
                # a body we can't size is never read, so it can't be checked: refuse it, don't send `{}` on
                self.close_connection = True
                why = "airlock: refused a request body without a valid Content-Length; nothing was sent"
                engine.log(f"airlock: refused POST {path} (no valid Content-Length, failing closed)")
                engine.audit_refusal(self.headers, None, path, why)
                return self._error(411, why)
            raw = self.rfile.read(n) if n else b""
            if path not in FILTERED:
                engine.log(f"airlock: refused POST {path} (unknown path, failing closed)")
                why = f"airlock: refused {path}; only the Messages API is allowed through"
                engine.audit_refusal(self.headers, None, path, why)
                return self._error(403, why)
            if engine.monitor:
                return self._monitor(raw, path)
            body = None
            try:
                body = json.loads(raw or b"{}")
                ctx = engine.filter_request(body, self.headers)
                # counting tokens sends the same text, so it gets the same check
                blocked = engine.raise_flags(engine.check_cross(ctx), via="claude-code")
                if not blocked and path == "/v1/messages":
                    engine.commit(ctx, "claude-code")
            except Blocked as b:
                engine.log(f"airlock: BLOCKED {b.reason}")
                # refusals are logged too, with what was found before, so the report and dashboard count them
                if b.ctx is not None:
                    engine.audit(b.ctx, path, b.reason)
                else:
                    engine.audit_refusal(self.headers, body, path, f"airlock: {b.reason}")
                return self._error(400, f"airlock: {b.reason}")
            except Exception as e:  # any filter bug fails closed
                traceback.print_exc()
                why = f"airlock: filter error ({type(e).__name__}); nothing was sent"
                engine.audit_refusal(self.headers, body, path, why)
                return self._error(400, why)
            engine.audit(ctx, path, blocked)
            if blocked:
                return self._error(400, blocked)
            summary = ", ".join(f"{f.type}" for f in ctx.findings.values())
            engine.log(f"airlock: [{ctx.identity}] {path} masked {len(ctx.findings)} "
                       f"({summary[:120]}){' +local model' if ctx.llm_used else ''}")
            out = json.dumps(body).encode()
            if dump_dir:
                os.makedirs(dump_dir, exist_ok=True)
                with open(os.path.join(dump_dir, f"{time.time():.3f}.json"), "wb") as f:
                    f.write(out)
            self._forward(out, vault=ctx.vault if path == "/v1/messages" else None)

        def _monitor(self, raw: bytes, path: str):
            """Monitor mode: check a copy, log what would happen, send the original unchanged."""
            would = None
            ctx = None
            try:
                body = json.loads(raw or b"{}")
                ctx = engine.filter_request(copy.deepcopy(body), self.headers)
                if path == "/v1/messages":
                    hits = engine.check_cross(ctx)
                    would = engine.raise_flags(hits, via="claude-code")
                    engine.commit(ctx, "claude-code")  # it really went out, so remember it
            except Blocked as b:
                would, ctx = b.reason, b.ctx
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                would = f"filter error ({type(e).__name__})"
            ctx = ctx or Ctx(identity=engine.identity_for(self.headers, {}))
            engine.audit(ctx, path, None, would_block=would)
            kinds = ", ".join(sorted({f.type for f in ctx.findings.values()}))
            engine.log(f"airlock: MONITOR [{ctx.identity}] {path} sent unchanged; would mask "
                       f"{len(ctx.findings)}{f' ({kinds})' if kinds else ''}"
                       + (f"; WOULD BLOCK: {would}" if would else ""))
            self._forward(raw)

        def _forward(self, body: bytes | None, vault=None):
            """vault: whose values to put back into the answer; None leaves it as it is."""
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            headers["Accept-Encoding"] = "identity"
            headers["Host"] = up.netloc
            if body is not None:
                headers["Content-Length"] = str(len(body))
            try:
                conn = _connect(upstream)
                conn.request(self.command, base_path + self.path, body=body, headers=headers)
                resp = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                return self._error(502, f"airlock: upstream unreachable ({e})", "api_error")
            ctype = resp.getheader("Content-Type", "")
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-encoding":
                    self.send_header(k, v)
            if self.command == "HEAD":
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                if vault and resp.status == 200 and "text/event-stream" in ctype:
                    sse = SSERewriter(engine, vault)
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        self._chunk(sse.feed_line(line.decode("utf-8").rstrip("\r\n")))
                    self._chunk(sse.feed_line(""))
                elif vault and resp.status == 200 and "json" in ctype:
                    msg = json.loads(resp.read())
                    self._chunk(json.dumps(engine.rehydrate_message(msg, vault)).encode())
                else:
                    while True:
                        data = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                        if not data:
                            break
                        self._chunk(data)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                pass
            finally:
                conn.close()

    return Handler


def preflight(port: int, token: str, identity: str | None) -> str | None:
    """Ask the proxy whether a session with this identity would be accepted. Returns the problem, if any."""
    def get(path: str, headers: dict) -> dict:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path, headers=headers)
            out = json.loads(conn.getresponse().read())
            return out if isinstance(out, dict) else {}
        finally:
            conn.close()

    try:
        # first without the token: whatever listens on this port may not be airlock
        if get("/_airlock/hello", {}).get("airlock") is not True:
            raise ValueError
        headers = {"x-airlock-token": token}
        if identity is not None:
            headers["x-airlock-identity"] = identity
        out = get("/_airlock/check", headers)
    except ConnectionRefusedError:
        return f"airlock: nothing listening on port {port}. Start it first: airlock serve"
    except (OSError, ValueError, http.client.HTTPException):
        return (f"airlock: port {port} is in use, but not by this version of airlock. If it is an older "
                "airlock, restart it: airlock serve")
    return out.get("error", {}).get("message", "airlock: the proxy refused") if out.get("airlock") is not True else None


def serve(engine: Engine, host: str, port: int, upstream: str, token: str, dump_dir: str | None = None):
    engine.static[token] = ("SECRET", "airlock", None)  # masked if a tool ever prints it
    if host not in LOOPBACK:
        print(f"airlock: warning, listening on {host}, other machines can reach this proxy", file=sys.stderr)
    srv = _Server((host, port), make_handler(engine, upstream, dump_dir, token, host))
    srv.daemon_threads = True
    lm = engine.lm
    engine.log(f"airlock: listening on http://{host}:{port} -> {upstream}")
    engine.log(f"airlock: local model {'%s at %s' % (lm.model, lm.url) if lm else 'OFF (rules only)'}; "
               f"fail_closed={engine.cfg.fail_closed}; cross-identity={engine.cfg.on_cross_identity}; "
               f"{len(engine.static)} known private values loaded")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
