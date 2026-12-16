"""Local HTTP proxy for the Anthropic API. Point Claude Code at it with
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 .

Fails closed: request bodies on paths it doesn't understand are refused, and a
filter error refuses the request rather than sending it unfiltered.
"""
from __future__ import annotations

import copy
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

from urllib.parse import urlparse

from .engine import Blocked, Ctx, Engine, SSERewriter

FILTERED = ("/v1/messages", "/v1/messages/count_tokens")
HOP = {"host", "content-length", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
       "upgrade", "accept-encoding", "te", "trailer", "x-airlock-identity"}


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


def make_handler(engine: Engine, upstream: str, dump_dir: str | None):
    up = urlparse(upstream)
    base_path = up.path.rstrip("/")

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
            self.end_headers()
            self.wfile.write(body)

        def _chunk(self, data: bytes):
            if data:
                self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
                self.wfile.flush()

        def do_GET(self):
            if self.path.split("?", 1)[0] == "/airlock/health":
                from . import __version__
                lm = engine.lm
                body = json.dumps({"ok": True, "app": "airlock", "version": __version__,
                                   "mode": engine.cfg.raw.get("mode", "enforce"),
                                   "local_model": lm.model if lm else None,
                                   "fail_closed": bool(engine.cfg.fail_closed)}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._forward(None)

        def do_HEAD(self):
            self._forward(None)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            path = self.path.split("?", 1)[0]
            if path not in FILTERED:
                engine.log(f"airlock: refused POST {path} (unknown path, failing closed)")
                engine.audit(Ctx(identity=engine.identity_for(self.headers, {})), path, "unknown path")
                return self._error(403, f"airlock: refused {path}; only the Messages API is allowed through")
            if engine.monitor:
                return self._monitor(raw, path)
            try:
                body = json.loads(raw or b"{}")
                ctx = engine.filter_request(body, self.headers)
                blocked = None
                if path == "/v1/messages":
                    blocked = engine.raise_flags(engine.check_cross(ctx), via="claude-code")
                    if not blocked:
                        engine.commit(ctx, "claude-code")
            except Blocked as b:
                engine.log(f"airlock: BLOCKED {b.reason}")
                # refusals are logged too, so the report and dashboard count them
                engine.audit(b.ctx or Ctx(identity=engine.identity_for(self.headers, {})), path, b.reason)
                return self._error(400, f"airlock: {b.reason}")
            except Exception as e:  # any filter bug fails closed
                traceback.print_exc()
                engine.audit(Ctx(identity=engine.identity_for(self.headers, {})), path,
                             f"filter error ({type(e).__name__})")
                return self._error(400, f"airlock: filter error ({type(e).__name__}); nothing was sent")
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
            self._forward(out, rewrite=(path == "/v1/messages"))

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
            self._forward(raw, rewrite=False)

        def _forward(self, body: bytes | None, rewrite: bool = False):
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
                if rewrite and resp.status == 200 and "text/event-stream" in ctype:
                    sse = SSERewriter(engine)
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        self._chunk(sse.feed_line(line.decode("utf-8").rstrip("\r\n")))
                    self._chunk(sse.feed_line(""))
                elif rewrite and resp.status == 200 and "json" in ctype:
                    msg = json.loads(resp.read())
                    self._chunk(json.dumps(engine.rehydrate_message(msg)).encode())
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


class _Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # Claude Code drops idle keep-alive connections; that's routine, not worth a traceback
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def serve(engine: Engine, host: str, port: int, upstream: str, dump_dir: str | None = None):
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"airlock: warning, listening on {host}, other machines can reach this proxy", file=sys.stderr)
    srv = _Server((host, port), make_handler(engine, upstream, dump_dir))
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
