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
import secrets
import socket
import ssl
import sys
import time
import traceback
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import runs
from .osutil import IS_WINDOWS


class _NobodyLeft(Exception):
    """The last session a proxy was for has ended."""


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows this option means something else: a second program may take a port that is in use,
    # and either one can get a connection. There a port in use is refused only without it.
    allow_reuse_address = not IS_WINDOWS
    sessions: runs.Sessions | None = None

    def server_bind(self):
        """Without the reverse-DNS lookup in HTTPServer.server_bind, which can stall startup for
        half a minute on macOS before the port starts listening."""
        if IS_WINDOWS:  # nor may a program that does set that option take ours
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def service_actions(self):  # serve_forever calls this twice a second
        if self.sessions is not None and self.sessions.over():
            raise _NobodyLeft

    def handle_error(self, request, client_address):
        # Claude Code drops idle keep-alive connections; that's routine, not worth a traceback
        if isinstance(sys.exc_info()[1], (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


from urllib.parse import urlparse

from .config import UnknownIdentity, settings_id
from .engine import Blocked, Ctx, Engine, SSERewriter

FILTERED = ("/v1/messages", "/v1/messages/count_tokens")
HOP = {"host", "content-length", "connection", "keep-alive", "proxy-connection", "transfer-encoding",
       "upgrade", "accept-encoding", "te", "trailer", "x-airlock-identity", "x-airlock-token",
       "x-airlock-settings", "x-airlock-pid", "x-airlock-folder"}
LOOPBACK = ("127.0.0.1", "localhost", "::1")
NO_TOKEN = ("this session has no valid airlock token. Start it with: airlock run -- claude "
            "(with the same AIRLOCK_HOME as the proxy)")
OTHER_SETTINGS = ("the proxy on this port was started for sessions with other settings than this one. "
                  "Restart this session with: airlock run --port N -- claude (N: a port of its own)")
NOT_SHARED = ("another session started the proxy on this port, and this one didn't sign in with it. "
              "Restart this session with: airlock run -- claude")
STOPPING = "this proxy is stopping, because no session needs it any more"


# Seconds. Connecting (TCP, the HTTPS proxy's tunnel and TLS) is quick or it isn't going to work,
# so a network that drops packets gets a clear 502 instead of ten minutes of nothing. Once
# connected, the API can take minutes before its first byte or between two parts of an answer
# (a long non-streamed answer, extended thinking), so each read may wait much longer.
# The name lookup before connecting isn't covered: the operating system sets its own limit.
CONNECT_TIMEOUT = 30.0
READ_TIMEOUT = 600.0


class BadProxySetting(ValueError):
    """HTTPS_PROXY is set to something that isn't a usable proxy address."""


def _connect(upstream: str, timeout: float | None = None) -> http.client.HTTPConnection:
    """A connection that isn't open yet; connect() is limited to `timeout` (CONNECT_TIMEOUT)."""
    timeout = CONNECT_TIMEOUT if timeout is None else timeout
    u = urlparse(upstream)
    if u.scheme == "http":
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if proxy:
        p = urlparse(proxy)
        if not p.hostname:
            raise BadProxySetting("no host name in it")
        try:
            p.port
        except ValueError:
            raise BadProxySetting("its port isn't a number") from None
        conn = http.client.HTTPSConnection(p.hostname, p.port or 443 if p.scheme == "https" else p.port or 80,
                                           timeout=timeout)
        conn.set_tunnel(u.hostname, u.port or 443)
        return conn
    return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout)


def _kind(e: BaseException | None) -> str:
    if e is None:
        return "no error given"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timed out"
    text = str(e).strip()
    return f"{type(e).__name__}: {text}" if text else type(e).__name__


def _proxy_where(proxy: str) -> str:
    """The proxy's host and port, never the user name and password a proxy URL can carry."""
    p = urlparse(proxy)
    try:
        port = p.port
    except ValueError:
        port = None
    port = port or (443 if p.scheme == "https" else 80)
    host = p.hostname or "?"
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def why_unreachable(e: BaseException, upstream: str) -> str:
    """Why a connection to the API (or the HTTPS proxy in front of it) couldn't be made, in plain words."""
    u = urlparse(upstream)
    proxy = None if u.scheme == "http" else os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if isinstance(e, BadProxySetting):
        return f"the HTTPS_PROXY setting isn't an address airlock can use ({e}; expected http://host:port)"
    via = f" through the HTTPS proxy {_proxy_where(proxy)}" if proxy else ""
    target = f"{u.hostname}{via}"
    if isinstance(e, socket.gaierror):
        name = urlparse(proxy).hostname if proxy else u.hostname
        return f"couldn't look up {name}: is this computer online?"
    if isinstance(e, ConnectionRefusedError):
        where = _proxy_where(proxy) if proxy else f"{u.hostname}:{u.port or (80 if u.scheme == 'http' else 443)}"
        return f"nothing accepted the connection at {where}"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return f"no answer while connecting to {target}"
    if isinstance(e, ssl.SSLCertVerificationError):
        return (f"the HTTPS certificate for {u.hostname} couldn't be verified ({e.verify_message}). "
                "Software that inspects HTTPS on this network, such as a company proxy or antivirus, can cause this")
    if isinstance(e, ssl.SSLError):
        return f"the HTTPS connection to {target} failed ({_kind(e)})"
    if proxy and "Tunnel connection failed" in str(e):
        return f"the HTTPS proxy {_proxy_where(proxy)} refused to connect to {u.hostname} ({str(e).strip()})"
    return f"couldn't reach {target} ({_kind(e)})"


def make_handler(engine: Engine, upstream: str, dump_dir: str | None, token: str, host: str = "127.0.0.1",
                 sessions: runs.Sessions | None = None):
    """sessions: set when `airlock run` started this proxy, which is then only for its sessions."""
    settings = settings_id(engine.cfg, engine.home, upstream, engine.lm is not None)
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
                return NO_TOKEN
            for identity in self.headers.get_all("x-airlock-identity", []):
                try:
                    engine.cfg.check_identity(identity)
                except UnknownIdentity as e:
                    return str(e)
            if self.path == "/_airlock/check":  # answers with the settings, so `airlock run` can compare them
                return None
            # A session that shares a proxy `airlock run` started says which settings it was promised.
            # Whatever listens on its port later must have the same, or nothing goes through.
            promised = self.headers.get("x-airlock-settings")
            if promised is None and sessions is not None:
                return NOT_SHARED
            if promised is not None and promised != settings:
                return OTHER_SETTINGS
            if sessions is not None and not sessions.add(self.headers.get("x-airlock-pid")):
                return STOPPING
            return None

        def _startup_check(self) -> bool:
            """Claude Code warms up its connection with HEAD /api/hello, before it adds any of its own
            headers, so it has no token. It is refused like any other request without one; it just isn't
            a blocked request. Only that exact request counts: a wrong token or a body doesn't."""
            return (self.command == "HEAD" and self.path == "/api/hello"
                    and self.headers.get("x-airlock-token") is None and self._body_length() == 0)

        def _admit(self) -> bool:
            try:
                why = self._refusal()
            except ValueError:  # a Host that can't be parsed
                why = "bad Host header"
            if why is None:
                return True
            if why == NO_TOKEN and self._startup_check():
                engine.log("airlock: Claude Code's startup check (HEAD /api/hello) carries no token; not sent on")
            else:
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
            nonce = self.headers.get("x-airlock-nonce", "")
            if self.path.split("?", 1)[0] == "/airlock/health":
                from . import __version__
                lm = engine.lm
                body = json.dumps({"ok": True, "app": "airlock", "version": __version__,
                                   "mode": engine.cfg.raw.get("mode", "enforce"),
                                   "local_model": lm.model if lm else None,
                                   "fail_closed": bool(engine.cfg.fail_closed)}).encode()
            elif self.path.startswith("/_airlock/"):  # asked by `airlock run` and the dashboard, never sent on
                out: dict = {"airlock": True}
                if self.path == "/_airlock/hello" and 0 < len(nonce) <= 200:
                    out["proof"] = hello_proof(token, nonce, self.server.server_address[1])
                if self.path == "/_airlock/check":
                    # lets the dashboard stop the proxy it started and nothing else
                    out |= {"pid": os.getpid(), "instance": os.environ.get("AIRLOCK_INSTANCE")}
                    # lets `airlock run` see whether this proxy does what its session wants, and join it if so
                    out |= {"settings": settings, "mode": engine.cfg.raw.get("mode", "enforce"),
                            "for_runs": sessions is not None, "marks_requests": True}
                    if sessions is not None and self.headers.get("x-airlock-settings") == settings:
                        out["joined"] = sessions.add(self.headers.get("x-airlock-pid"))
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
            runs.note_request(engine.home, self.headers.get("x-airlock-pid"))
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
            except BadProxySetting as e:
                engine.log(f"airlock: {why_unreachable(e, upstream)}")
                return self._error(502, f"airlock: {why_unreachable(e, upstream)}. Nothing was sent.", "api_error")
            try:
                try:
                    conn.connect()  # DNS, TCP, the HTTPS proxy's tunnel and TLS: nothing has left yet
                except (OSError, http.client.HTTPException) as e:
                    engine.log(f"airlock: {why_unreachable(e, upstream)}")
                    return self._error(502, f"airlock: {why_unreachable(e, upstream)}. Nothing was sent.",
                                       "api_error")
                conn.sock.settimeout(READ_TIMEOUT)  # connected: now the API may take its time
                try:
                    conn.request(self.command, base_path + self.path, body=body, headers=headers)
                    resp = conn.getresponse()
                except (OSError, http.client.HTTPException) as e:
                    why = (f"the connection to {up.hostname} broke before it answered ({_kind(e)}). "
                           "The request may have reached the API")
                    engine.log(f"airlock: {why}")
                    return self._error(502, f"airlock: {why}.", "api_error")
                self._answer(resp, vault)
            finally:
                conn.close()

        def _answer(self, resp: http.client.HTTPResponse, vault) -> None:
            ctype = resp.getheader("Content-Type", "")
            put_back = bool(vault) and resp.status == 200
            if put_back and "json" in ctype and "text/event-stream" not in ctype:
                # read it whole before answering, so a broken answer becomes a clear error, not a cut-off one
                try:
                    msg = json.loads(resp.read())
                    out = json.dumps(engine.rehydrate_message(msg, vault)).encode()
                except (OSError, http.client.HTTPException, ValueError) as e:
                    why = f"the API's answer couldn't be read ({_kind(e)})"
                    engine.log(f"airlock: {why}")
                    return self._error(502, f"airlock: {why}.", "api_error")
                self._head(resp, {"Content-Length": str(len(out))})
                if self.command != "HEAD":
                    self.wfile.write(out)
                return
            self._head(resp, {"Content-Length": "0"} if self.command == "HEAD" else {"Transfer-Encoding": "chunked"})
            if self.command == "HEAD":
                return
            stream = "text/event-stream" in ctype
            sse = SSERewriter(engine, vault) if put_back and stream else None
            ended = False  # saw message_stop or an error event: the stream is whole
            held = b""  # with nothing to put back, a stream is still sent one whole event at a time
            try:
                while True:
                    try:
                        line = resp.readline() if stream else (
                            resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536))
                    except (OSError, http.client.HTTPException) as e:
                        broke = e
                        break
                    if not line:
                        broke = None
                        break
                    if not stream:
                        self._chunk(line)
                        continue
                    text = line.decode("utf-8", "replace")
                    if text.startswith("event:") and text[6:].strip() in ("message_stop", "error"):
                        ended = True
                    if sse:
                        self._chunk(sse.feed_line(text.rstrip("\r\n")))
                    elif text.strip("\r\n"):
                        held += line
                    else:  # a blank line ends an event: send it whole
                        self._chunk(held + line)
                        held = b""
                cut_off = stream and resp.status == 200 and not ended
                if held and not cut_off:  # a whole stream whose last event had no closing blank line
                    self._chunk(held)
                if sse and not cut_off:  # a cut-off stream's last lines (and `held`) are a cut-off event: dropped
                    self._chunk(sse.finish())
                if cut_off:
                    # Claude Code would show a cut-off answer as if it were whole: say what happened instead
                    why = (f"the API stopped in the middle of its answer ({_kind(broke)})" if broke
                           else "the API closed the connection before its answer was complete")
                    engine.log(f"airlock: {why}")
                    self._chunk(b"\n" + SSERewriter._event("error", {"type": "error", "error": {
                        "type": "api_error", "message": f"airlock: {why}. Try again."}}))
                elif broke is not None:
                    # nothing in a plain body can say so: don't end it as if it were whole
                    engine.log(f"airlock: the API stopped in the middle of its answer ({_kind(broke)})")
                    self.close_connection = True
                    return
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, socket.timeout):
                self.close_connection = True  # Claude Code went away: nobody to tell

        def _head(self, resp: http.client.HTTPResponse, extra: dict) -> None:
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP and k.lower() != "content-encoding":
                    self.send_header(k, v)
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()

    return Handler


def hello_proof(token: str, nonce: str, port: int) -> str:
    """Shows that whoever answers on `port` has the token, without sending it. The port is part of it,
    so an answer passed on from an airlock on another port doesn't fit. ui/ control.ts has the same."""
    return hmac.new(token.encode(), f"airlock hello {port} {nonce}".encode("utf-8", "replace"), "sha256").hexdigest()


class Refused(Exception):
    """What listens on the port won't take this session; says why."""


def preflight(port: int, token: str, identity: str | None, settings: str, pid: int) -> dict:
    """Ask the proxy to take this session. Returns what it says about itself (see /_airlock/check).

    Raises Refused, or ConnectionError when nothing listens or the proxy stopped just now.
    """
    def get(path: str, headers: dict) -> dict:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path, headers=headers)
            out = json.loads(conn.getresponse().read())
            return out if isinstance(out, dict) else {}
        finally:
            conn.close()

    try:
        # first without the token: whatever listens on this port may not be the user's airlock
        nonce = secrets.token_hex(16)
        proof = get("/_airlock/hello", {"x-airlock-nonce": nonce}).get("proof")
        if not isinstance(proof, str) or not hmac.compare_digest(
                proof.encode("utf-8", "replace"), hello_proof(token, nonce, port).encode()):
            raise ValueError
        headers = {"x-airlock-token": token, "x-airlock-settings": settings, "x-airlock-pid": str(pid)}
        if identity is not None:
            headers["x-airlock-identity"] = identity
        out = get("/_airlock/check", headers)
        if out.get("airlock") is True and "settings" not in out:
            raise ValueError
        health = get("/airlock/health", {})
    except ConnectionError:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise Refused(f"airlock: port {port} is in use, but not by this version of airlock with this AIRLOCK_HOME. "
                      "If it is an older airlock, restart it: airlock serve. Otherwise pick another port with --port") from None
    if out.get("airlock") is not True:
        raise Refused(out.get("error", {}).get("message", "airlock: the proxy refused"))
    notes = out["notes"] = []
    if out["mode"] != "enforce":
        notes.append(f"airlock: WARNING the proxy on port {port} is in MONITOR mode: requests go out unchanged and "
                     "nothing is masked")
    if not health.get("fail_closed"):
        notes.append("airlock: WARNING this proxy fails open: when the local model fails, requests go out with "
                     "only the rules applied")
    if not health.get("local_model"):
        notes.append("airlock: WARNING this proxy runs without the local model: only the rules apply, so names "
                     "in free text can get through")
    return out


def serve(engine: Engine, host: str, port: int, upstream: str, token: str, dump_dir: str | None = None,
          for_run: int | None = None):
    """for_run: the process id of the `airlock run` that starts this proxy. It then takes only sessions
    with the same settings, and stops when the last of them has ended."""
    engine.static[token] = ("SECRET", "airlock", None)  # masked if a tool ever prints it
    if host not in LOOPBACK:
        print(f"airlock: warning, listening on {host}, other machines can reach this proxy", file=sys.stderr)
    sessions = runs.Sessions(for_run) if for_run else None
    srv = _Server((host, port), make_handler(engine, upstream, dump_dir, token, host, sessions))
    srv.sessions = sessions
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
    except _NobodyLeft:
        runs.open_runs(engine.home)  # clears the marks of the sessions that ended
        engine.log(f"airlock: no session needs the proxy on port {port} any more; stopped")
    finally:
        srv.server_close()
