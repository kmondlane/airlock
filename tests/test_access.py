"""Only Claude Code sessions started by airlock may use the proxy, under a known identity.

Runs the real `airlock serve` and `airlock run` against a local stand-in API.

  python3 tests/test_access.py
"""
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock import config  # noqa: E402
from airlock.dashboard import read_audit  # noqa: E402
from airlock.engine import Engine  # noqa: E402
from airlock.proxy import _Server, make_handler  # noqa: E402

KEY = "sk-ant-" + "Q7x" * 10


class Api(http.server.BaseHTTPRequestHandler):
    """Stands in for Anthropic: always answers with the first key's placeholder."""
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        Api.seen.append((dict(self.headers), self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.answer()

    def do_GET(self):
        Api.seen.append((dict(self.headers), self.path))
        self.answer()

    def do_HEAD(self):
        Api.seen.append((dict(self.headers), self.path))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def answer(self):
        out = json.dumps({"content": [{"type": "text", "text": "the key is [[KEY_1]]"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def airlock(*args, **kw):
    return subprocess.run([sys.executable, "-m", "airlock", "--config", str(CONFIG), *args], cwd=TMP, env=ENV,
                          capture_output=True, text=True, timeout=60, **kw)


def setUpModule():
    global TMP, CONFIG, ENV, PORT, API, PROC
    TMP = Path(tempfile.mkdtemp(prefix="airlock-access-"))
    CONFIG = TMP / "config.json"
    CONFIG.write_text(json.dumps({"default_identity": "personal", "local_model": {"enabled": False},
                                  "identities": {"work": {}, "personal": {}}, "desktop_notifications": False}))
    ENV = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_CUSTOM_HEADERS"}
    ENV.update(AIRLOCK_HOME=str(TMP / "home"), PYTHONPATH=str(ROOT))
    API = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=API.serve_forever, daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        PORT = s.getsockname()[1]
    PROC = subprocess.Popen([sys.executable, "-m", "airlock", "--config", str(CONFIG), "serve", "--port", str(PORT),
                             "--upstream", f"http://127.0.0.1:{API.server_port}"],
                            cwd=TMP, env=ENV, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try:
            return socket.create_connection(("127.0.0.1", PORT), timeout=1).close()
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("the proxy did not start")


def tearDownModule():
    PROC.kill()
    PROC.wait()
    API.shutdown()
    API.server_close()


def token():
    f = TMP / "home" / "token"
    return f.read_text().strip() if f.exists() else "no-token-file"


def call(method="POST", path="/v1/messages", text="hi", auth=True, **headers):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    h = {"Content-Type": "application/json", **({"x-airlock-token": token()} if auth else {}),
         **{k.replace("_", "-"): v for k, v in headers.items()}}
    body = json.dumps({"tools": [{"name": "Read"}], "messages": [{"role": "user", "content": text}]})
    c.request(method, path, body if method == "POST" else None, h)
    r = c.getresponse()
    out = r.read().decode()
    c.close()
    return r.status, out


class OnlyOurSessions(unittest.TestCase):
    def setUp(self):
        self.assertEqual(call(text=f"my key {KEY}")[0], 200)  # now there is a secret to steal
        Api.seen.clear()

    def refused(self, **kw):
        status, out = call(**kw)
        self.assertEqual(status, 403, out)
        self.assertNotIn(KEY, out)
        self.assertEqual(Api.seen, [], "a refused request was sent on")

    def test_a_session_started_by_airlock_works(self):
        status, out = call()
        self.assertEqual(status, 200)
        self.assertIn(KEY, out)
        self.assertNotIn(token(), json.dumps(Api.seen), "the token must stay on this machine")

    def test_no_token_or_a_wrong_one(self):
        for path in ("/v1/messages", "/v1/messages/count_tokens"):
            self.refused(path=path, auth=False)
            self.refused(path=path, auth=False, x_airlock_token="wrong")
            self.refused(path=path, auth=False, x_airlock_token="caf\u00e9")
        self.refused(method="GET", path="/v1/models", auth=False)

    def test_a_large_refused_request_still_gets_its_answer(self):
        self.refused(auth=False, text="x" * 3_000_000)

    def test_web_pages_even_with_the_token(self):
        self.refused(Origin="https://evil.example")
        self.refused(Origin="null")
        self.refused(Sec_Fetch_Site="cross-site")

    def test_dns_rebinding(self):
        for host in ("evil.example", f"evil.example:{PORT}", "127.0.0.1.evil.example", "localhost.evil.example", ""):
            self.refused(Host=host)
        for host in (f"localhost:{PORT}", "127.0.0.1", f"[::1]:{PORT}", f"LOCALHOST:{PORT}"):
            self.assertEqual(call(Host=host)[0], 200, host)

    def test_a_cross_site_post_leaves_no_trace(self):
        text = "permission is hereby granted free of charge to any person obtaining a copy of this software and files"
        call(auth=False, text=text, x_airlock_identity="work", Content_Type="text/plain", Origin="https://evil.example")
        status, out = call(text=text, x_airlock_identity="personal")
        self.assertEqual(status, 200, out)

    def test_the_token_is_masked_if_a_tool_prints_it(self):
        call(text=f"env says {token()} here")
        self.assertNotIn(token(), json.dumps(Api.seen))


class StartupCheck(unittest.TestCase):
    """Claude Code starts with HEAD /api/hello, without a token: refused, but not a blocked request."""

    def ask(self, method="HEAD", path="/api/hello", body=None, monitor=False, **headers):
        """One request to a new proxy: its status, and what its audit log says about it."""
        tmp = Path(tempfile.mkdtemp(prefix="airlock-hello-"))
        (tmp / "config.json").write_text(json.dumps({"local_model": {"enabled": False},
                                                     "mode": "monitor" if monitor else "enforce"}))
        engine = Engine(config.load(str(tmp / "config.json")), tmp / "home", None, log=lambda m: None)
        srv = _Server(("127.0.0.1", 0), make_handler(engine, f"http://127.0.0.1:{API.server_port}", None, "t" * 32))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        Api.seen.clear()
        c = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=20)
        try:
            c.request(method, path, body, {k.replace("_", "-"): v for k, v in headers.items()})
            r = c.getresponse()
            r.read()
            return r.status, [e["blocked"] for e in read_audit(tmp / "home")]
        finally:
            c.close()
            srv.shutdown()
            srv.server_close()
            engine.ledger.close()

    def test_it_is_refused_and_not_logged_as_blocked(self):
        for monitor in (False, True):
            self.assertEqual(self.ask(monitor=monitor), (403, []))
            self.assertEqual(Api.seen, [], "a request without a token was sent on")

    def test_nothing_else_without_the_token_gets_through_or_goes_unlogged(self):
        for kw in ({"method": "GET"}, {"method": "POST", "body": "{}"}, {"body": "my key"},
                   {"path": "/api/hello?x=1"}, {"path": "/api/hello/"}, {"path": "/api/hello/../../v1/models"},
                   {"path": "/v1/models"}, {"path": "/v1/messages"},
                   {"x_airlock_token": "wrong"}, {"x_airlock_token": ""},
                   {"Transfer_Encoding": "chunked"},
                   {"Origin": "https://evil.example"}, {"Sec_Fetch_Site": "cross-site"}, {"Host": "evil.example"}):
            for monitor in (False, True):
                with self.subTest(monitor=monitor, **kw):
                    status, blocked = self.ask(monitor=monitor, **kw)
                    self.assertEqual(status, 403)
                    self.assertEqual(len(blocked), 1, "a refusal that should be in the audit log isn't")
                    self.assertEqual(Api.seen, [], "a request without a token was sent on")

    def test_with_the_token_it_still_reaches_the_api(self):
        self.assertEqual(self.ask(x_airlock_token="t" * 32), (200, []))
        self.assertEqual([path for _, path in Api.seen], ["/api/hello"])


class BodiesWithoutALength(unittest.TestCase):
    """A body airlock can't size is never read, so it must be refused, not sent on unchecked."""

    def raw(self, headers: bytes, body: bytes) -> bytes:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
        s.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                  + f"x-airlock-token: {token()}\r\n".encode() + headers + b"\r\n" + body)
        out = b""
        try:
            while chunk := s.recv(65536):
                out += chunk
        except socket.timeout:
            pass
        s.close()
        return out

    def test_chunked_and_bad_lengths_are_refused(self):
        body = json.dumps({"messages": [{"role": "user", "content": f"my key {KEY}"}]}).encode()
        chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        for headers, sent in ((b"Transfer-Encoding: chunked\r\n", chunked),
                              (b"Content-Length: abc\r\n", body),
                              (b"Content-Length: -5\r\n", body),
                              (f"Content-Length: {len(body)}\r\nContent-Length: 3\r\n".encode(), body)):
            Api.seen.clear()
            out = self.raw(headers, sent)
            self.assertTrue(out.startswith(b"HTTP/1.1 411"), (headers, out[:200]))
            self.assertNotIn(KEY.encode(), out)
            self.assertEqual(Api.seen, [], f"a body airlock couldn't size was sent on: {headers}")


class KnownIdentities(unittest.TestCase):
    def test_the_proxy_refuses_an_unknown_identity(self):
        Api.seen.clear()
        for name in ("wrok", "Work", ""):
            status, out = call(x_airlock_identity=name)
            self.assertEqual(status, 403, out)
            self.assertIn("personal, work", out)
        self.assertEqual(Api.seen, [])
        self.assertEqual(call(x_airlock_identity="work")[0], 200)

    def test_commands_refuse_an_unknown_identity(self):
        note = TMP / "note.txt"
        note.write_text("hello")
        for args in (["ingest", "--identity", "wrok", str(note)], ["watch", "--identity", "wrok", str(TMP)],
                     ["scan", "--identity", "wrok", str(note)]):
            with self.subTest(args=args[0]):
                p = airlock(*args)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("wrok", p.stderr)

    def test_an_unknown_default_identity_stops_airlock(self):
        bad = TMP / "bad.json"
        bad.write_text(json.dumps({"default_identity": "wrok", "identities": {"work": {}}}))
        p = subprocess.run([sys.executable, "-m", "airlock", "--config", str(bad), "report"], cwd=TMP, env=ENV,
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("default_identity", p.stderr)


class Run(unittest.TestCase):
    SHOW = "import os; print(os.environ.get('ANTHROPIC_CUSTOM_HEADERS'))"

    def run_child(self, *args, port=None, headers=None):
        env = dict(ENV, **({"ANTHROPIC_CUSTOM_HEADERS": headers} if headers else {}))
        return subprocess.run([sys.executable, "-m", "airlock", "--config", str(CONFIG), "run", "--port",
                               str(port or PORT), *args, "--", sys.executable, "-c", self.SHOW],
                              cwd=TMP, env=env, capture_output=True, text=True, timeout=60)

    def told(self, p):
        """The header lines the command got, but for its folder and process id, which are checked here."""
        lines = set(p.stdout.split("\n")) - {""}
        folder = [x for x in lines if x.startswith("x-airlock-folder: ")]
        self.assertEqual(len(folder), 1, p.stdout)
        self.assertTrue(os.path.samefile(folder[0].split(": ", 1)[1], TMP))
        pid = [x for x in lines if x.startswith("x-airlock-pid: ")]
        self.assertEqual(len(pid), 1, p.stdout)
        self.assertRegex(pid[0], r"^x-airlock-pid: [1-9][0-9]*$")
        return lines - set(folder) - set(pid)

    def test_passes_the_token_and_identity(self):
        p = self.run_child("--identity", "work")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.told(p), {f"x-airlock-token: {token()}", "x-airlock-identity: work"})

    def test_keeps_other_headers_and_replaces_its_own(self):
        p = self.run_child("--identity", "work", headers="x-team: a\nX-Airlock-Token: old\nx-airlock-identity: personal")
        self.assertEqual(self.told(p),
                         {"x-team: a", f"x-airlock-token: {token()}", "x-airlock-identity: work"})

    def test_a_nested_run_keeps_the_outer_identity(self):
        self.assertIn("x-airlock-identity: work", self.run_child(headers="x-airlock-identity: work").stdout)

    def test_a_typo_stops_before_the_command_starts(self):
        for name in ("wrok", ""):
            p = self.run_child("--identity", name)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(p.stdout, "")
            self.assertIn("personal, work", p.stderr)

    def test_something_else_on_the_port(self):
        Api.seen.clear()
        p = self.run_child(port=API.server_port)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(p.stdout, "")
        self.assertNotIn(token(), json.dumps(Api.seen), "the token went to another program")


if __name__ == "__main__":
    unittest.main(verbosity=2)
