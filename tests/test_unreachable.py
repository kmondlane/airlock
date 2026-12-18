"""Clear answers when the API or the local model can't be reached, or stops mid-answer.

Each case checks what Claude Code is shown: a 502 in the Messages API's error shape that
says what went wrong and whether anything was sent, or, once a stream has started, an
`error` event (the shape Anthropic documents for errors in a stream) instead of an answer
that just stops. And that the connection is never left hanging.

  python3 tests/test_unreachable.py
"""
import contextlib
import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from airlock import detect  # noqa: E402
from airlock.engine import Blocked  # noqa: E402
from airlock import proxy  # noqa: E402
from airlock.proxy import _Server, make_handler, why_unreachable  # noqa: E402
from test_anthropic_shapes import accumulate, engine, events, fixture  # noqa: E402

TOKEN = "t" * 32


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(handler) -> _Server:
    srv = _Server(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def proxy_to(upstream: str) -> _Server:
    return serve(make_handler(engine(), upstream, None, TOKEN))


def post(px: _Server, stream: bool = True):
    c = http.client.HTTPConnection("127.0.0.1", px.server_port, timeout=20)
    try:
        c.request("POST", "/v1/messages", json.dumps({
            "model": "m", "max_tokens": 10, "stream": stream, "messages": [{"role": "user", "content": "hi"}]}),
            {"Content-Type": "application/json", "x-airlock-token": TOKEN})
        r = c.getresponse()
        return r.status, r.read().decode("utf-8")
    finally:
        c.close()


class Upstream(BaseHTTPRequestHandler):
    """Sends the start of a documented answer, then stops in a way the test picks."""
    protocol_version = "HTTP/1.1"
    how = "drop"

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.how == "json-cut":  # says 313 bytes, sends 40, closes
            body = fixture("message_text.json").encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body[:40])
        elif self.how == "json-garbled":
            body = b"<html>bad gateway</html>"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:  # the documented basic stream, cut in the middle of an event
            data = fixture("stream_basic_text.sse").encode()
            data = data[:data.index(b'"text": "!"')]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()
        self.connection.shutdown(socket.SHUT_RDWR)
        self.close_connection = True


@contextlib.contextmanager
def https_proxy(value):
    """Run with HTTPS_PROXY set to `value` (None: unset), whatever this machine has."""
    old = {k: os.environ.pop(k, None) for k in ("HTTPS_PROXY", "https_proxy")}
    if value is not None:
        os.environ["HTTPS_PROXY"] = value
    try:
        yield
    finally:
        os.environ.pop("HTTPS_PROXY", None)
        os.environ.update({k: v for k, v in old.items() if v is not None})


class CantConnect(unittest.TestCase):
    def test_nothing_listening(self):
        px = proxy_to(f"http://127.0.0.1:{closed_port()}")
        status, body = post(px)
        self.assertEqual(status, 502)
        err = json.loads(body)
        self.assertEqual(err["type"], "error")
        self.assertEqual(err["error"]["type"], "api_error")
        self.assertIn("nothing accepted the connection at 127.0.0.1:", err["error"]["message"])
        self.assertIn("Nothing was sent", err["error"]["message"])

    def test_name_that_doesnt_resolve(self):
        with https_proxy(None):
            why = why_unreachable(socket.gaierror(-2, "Name or service not known"), "https://api.anthropic.com")
        self.assertEqual(why, "couldn't look up api.anthropic.com: is this computer online?")

    def test_https_proxy_password_is_never_shown(self):
        # a proxy URL can carry a user name and password: the message names only the host and port
        with https_proxy("http://alice:s3cret-pass@proxy.corp.example:3128"):
            for e in (OSError("Tunnel connection failed: 407 Proxy Authentication Required"),
                      ConnectionRefusedError(111, "Connection refused"), socket.timeout("timed out"),
                      socket.gaierror(-2, "Name or service not known")):
                why = why_unreachable(e, "https://api.anthropic.com")
                self.assertNotIn("s3cret-pass", why)
                self.assertNotIn("alice", why)
            self.assertIn("proxy.corp.example:3128",
                          why_unreachable(ConnectionRefusedError(111, "refused"), "https://api.anthropic.com"))

    def test_https_proxy_setting_that_cant_be_read(self):
        # a port that isn't a number: a clear 502, not a dropped connection
        with https_proxy("http://proxy.corp.example:notaport"):
            px = proxy_to("https://api.anthropic.com")
            status, body = post(px)
        self.assertEqual(status, 502)
        msg = json.loads(body)["error"]["message"]
        self.assertIn("HTTPS_PROXY", msg)
        self.assertIn("Nothing was sent", msg)

    def test_https_proxy_is_named(self):
        with https_proxy("http://proxy.corp.example:3128"):
            why = why_unreachable(OSError("Tunnel connection failed: 407 Proxy Authentication Required"),
                                  "https://api.anthropic.com")
            self.assertIn("HTTPS proxy proxy.corp.example:3128 refused", why)
            self.assertIn("407", why)
            self.assertIn("through the HTTPS proxy",
                          why_unreachable(socket.timeout("timed out"), "https://api.anthropic.com"))


@contextlib.contextmanager
def timeouts(connect, read):
    old = proxy.CONNECT_TIMEOUT, proxy.READ_TIMEOUT
    proxy.CONNECT_TIMEOUT, proxy.READ_TIMEOUT = connect, read
    try:
        yield
    finally:
        proxy.CONNECT_TIMEOUT, proxy.READ_TIMEOUT = old


@contextlib.contextmanager
def silent_port():
    """Accepts TCP connections (the OS does, from the listen queue) and never says a word."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    try:
        yield s.getsockname()[1]
    finally:
        s.close()


class Slow(Upstream):
    """Answers the documented plain message after a pause, like an API thinking before its first byte."""
    pause = 1.5

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        time.sleep(self.pause)
        body = fixture("message_text.json").encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Timeouts(unittest.TestCase):
    """Connecting gives up quickly; waiting for the API's answer doesn't."""

    def test_defaults(self):
        self.assertLessEqual(proxy.CONNECT_TIMEOUT, 60)
        self.assertGreaterEqual(proxy.READ_TIMEOUT, 300)
        self.assertEqual(proxy._connect("https://api.anthropic.com").timeout, proxy.CONNECT_TIMEOUT)

    def test_tls_handshake_that_never_answers(self):
        with silent_port() as port, https_proxy(None), timeouts(0.5, 600):
            px = proxy_to(f"https://127.0.0.1:{port}")
            t0 = time.time()
            status, body = post(px)
        self.assertLess(time.time() - t0, 10)
        self.assertEqual(status, 502)
        msg = json.loads(body)["error"]["message"]
        self.assertIn("no answer while connecting to 127.0.0.1", msg)
        self.assertIn("Nothing was sent", msg)

    def test_https_proxy_that_never_answers_connect(self):
        with silent_port() as port, https_proxy(f"http://127.0.0.1:{port}"), timeouts(0.5, 600):
            px = proxy_to("https://api.anthropic.com")
            t0 = time.time()
            status, body = post(px)
        self.assertLess(time.time() - t0, 10)
        self.assertEqual(status, 502)
        msg = json.loads(body)["error"]["message"]
        self.assertIn("no answer while connecting to api.anthropic.com through the HTTPS proxy 127.0.0.1:", msg)

    def test_slow_answer_isnt_held_to_the_connect_limit(self):
        up = serve(Slow)
        with timeouts(0.5, 600):
            status, body = post(proxy_to(f"http://127.0.0.1:{up.server_port}"), stream=False)
        self.assertEqual(status, 200, body)
        self.assertEqual(json.loads(body)["type"], "message")

    def test_answer_slower_than_the_read_limit(self):
        up = serve(Slow)
        with timeouts(5, 0.5):
            status, body = post(proxy_to(f"http://127.0.0.1:{up.server_port}"), stream=False)
        self.assertEqual(status, 502)
        msg = json.loads(body)["error"]["message"]
        self.assertIn("broke before it answered (timed out)", msg)
        self.assertIn("may have reached the API", msg)


class CutOff(unittest.TestCase):
    def test_stream_dropped_mid_event_ends_with_an_error_event(self):
        Upstream.how = "drop"
        px = proxy_to(f"http://127.0.0.1:{serve(Upstream).server_port}")
        t0 = time.time()
        status, body = post(px)
        self.assertLess(time.time() - t0, 10, "the client was left waiting")
        self.assertEqual(status, 200)
        evs = events(body)
        name, data = evs[-1]
        self.assertEqual(name, "error")
        err = json.loads(data)
        self.assertEqual(err["error"]["type"], "api_error")
        self.assertIn("before its answer was complete", err["error"]["message"])
        # what arrived whole still arrives; the cut-off event doesn't
        self.assertEqual(accumulate(body)[0]["text"], "Hello")
        for _, d in evs[:-1]:
            json.loads(d)

    def test_stream_dropped_mid_event_in_monitor_mode(self):
        # monitor mode sends answers on without putting anything back: the error event must still
        # stand on its own, not run into the half event before it
        Upstream.how = "drop"
        e = engine()
        e.cfg.raw["mode"] = "monitor"
        px = serve(make_handler(e, f"http://127.0.0.1:{serve(Upstream).server_port}", None, TOKEN))
        status, body = post(px)
        self.assertEqual(status, 200)
        evs = events(body)
        name, data = evs[-1]
        self.assertEqual(name, "error")
        self.assertIn("before its answer was complete", json.loads(data)["error"]["message"])
        for _, d in evs[:-1]:
            json.loads(d)
        self.assertEqual(accumulate(body)[0]["text"], "Hello")

    def test_json_answer_cut_off_is_a_502(self):
        Upstream.how = "json-cut"
        px = proxy_to(f"http://127.0.0.1:{serve(Upstream).server_port}")
        status, body = post(px, stream=False)
        self.assertEqual(status, 502)
        self.assertIn("the API's answer couldn't be read", json.loads(body)["error"]["message"])

    def test_json_answer_that_isnt_json_is_a_502(self):
        Upstream.how = "json-garbled"
        px = proxy_to(f"http://127.0.0.1:{serve(Upstream).server_port}")
        status, body = post(px, stream=False)
        self.assertEqual(status, 502)
        self.assertIn("the API's answer couldn't be read", json.loads(body)["error"]["message"])

    def test_whole_stream_gets_no_error_event(self):
        class Whole(Upstream):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                data = fixture("stream_basic_text.sse").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        px = proxy_to(f"http://127.0.0.1:{serve(Whole).server_port}")
        status, body = post(px)
        self.assertEqual(status, 200)
        self.assertEqual(events(body)[-1][0], "message_stop")
        self.assertNotIn("event: error", body)


class LocalModel(unittest.TestCase):
    def test_not_running(self):
        lm = detect.LocalModel(f"http://127.0.0.1:{closed_port()}/v1/chat/completions", "qwen2.5:3b", timeout=5)
        with self.assertRaises(detect.LocalModelError) as cm:
            lm.scan("Dana met Marcus")
        self.assertTrue(str(cm.exception).startswith("local model not running: nothing is answering at 127.0.0.1:"))
        self.assertIn("ollama serve", cm.exception.hint)

    def test_model_not_pulled(self):
        class NotFound(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = b'{"error":{"message":"not found"}}'
                self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = serve(NotFound)
        lm = detect.LocalModel(f"http://127.0.0.1:{srv.server_port}/v1/chat/completions", "qwen2.5:3b", timeout=5)
        with self.assertRaises(detect.LocalModelError) as cm:
            lm.scan("Dana met Marcus")
        self.assertIn("local model qwen2.5:3b not found", str(cm.exception))
        self.assertIn("ollama pull qwen2.5:3b", cm.exception.hint)

    def test_slow_and_unreadable(self):
        e = detect.model_failure(urllib.error.URLError(socket.timeout("timed out")), "http://127.0.0.1:11434/v1/x",
                                 "qwen2.5:3b", 90)
        self.assertEqual(str(e), "local model qwen2.5:3b gave no answer within 90 seconds")
        e = detect.model_failure(json.JSONDecodeError("x", "y", 0), "http://127.0.0.1:11434/v1/x", "m", 90)
        self.assertIn("couldn't read", str(e))

    def test_the_hint_reaches_claude_code(self):
        tmp_engine = engine()
        tmp_engine.lm = detect.LocalModel(f"http://127.0.0.1:{closed_port()}/v1/chat/completions", "qwen2.5:3b",
                                          timeout=5)
        body = {"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "Dana met Marcus"}]}
        with self.assertRaises(Blocked) as cm:
            tmp_engine.filter_request(body, {})
        reason = cm.exception.reason
        self.assertIn("local model not running", reason)
        self.assertIn("Nothing was sent. Start Ollama (the Ollama app, or `ollama serve`)", reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
