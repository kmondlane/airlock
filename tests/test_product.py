"""Setup, health check and dashboard, checked offline on any OS.

  python3 tests/test_product.py

Covers: `airlock init` writes an owner-only config and won't overwrite without --force;
`airlock doctor` passes with a model and proxy running and fails with a fix when the model
is down; the proxy's /airlock/health; the dashboard's numbers, its host check and that it
never shows private values, and that it says what to do when the proxy is down, in monitor
mode or there is nothing to show yet. All names here are made up.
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

from airlock import __main__ as cli  # noqa: E402
from airlock import dashboard  # noqa: E402
from airlock.ledger import Ledger, append_audit  # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, proc, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    raise RuntimeError(f"port {port} never opened")


def get(port, path, host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("GET", path, headers={"Host": host} if host else {})
    r = c.getresponse()
    try:
        return r.status, r.read().decode()
    finally:
        c.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="airlock-product-"))
        self.env = dict(os.environ, AIRLOCK_HOME=str(self.tmp / "home"), PYTHONPATH=str(ROOT))
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            self.env.pop(k, None)
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.kill()
            p.wait()

    def airlock(self, *args):
        return subprocess.run([sys.executable, "-m", "airlock", *args], cwd=self.tmp, env=self.env,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def start(self, *args, port):
        p = subprocess.Popen([sys.executable, *args], cwd=self.tmp, env=self.env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        wait_port(port, p)
        return p


class Init(Base):
    def test_init_writes_config_and_refuses_overwrite(self):
        work, play = self.tmp / "work", self.tmp / "play"
        work.mkdir()
        play.mkdir()
        cfg = Path(self.env["AIRLOCK_HOME"]) / "config.json"
        out = self.airlock("init", "--no-prompt", "--work-path", str(work), "--personal-path", str(play),
                           "--work-term", "Acme Labs", "--work-account", "alex@acme.example")
        self.assertIn("Wrote", out.stdout, out.stderr)
        data = json.loads(cfg.read_text())
        self.assertEqual(data["identities"]["work"]["denylist"], ["Acme Labs"])
        self.assertEqual(data["identities"]["work"]["accounts"], ["alex@acme.example"])
        self.assertEqual(Path(data["identities"]["personal"]["paths"][0]), play.resolve())
        if os.name == "posix":
            self.assertEqual(cfg.stat().st_mode & 0o077, 0, "config must be owner-only")

        again = self.airlock("init", "--no-prompt")
        self.assertEqual(again.returncode, 1)
        self.assertIn("already exists", again.stderr)
        self.assertEqual(json.loads(cfg.read_text()), data)

        forced = self.airlock("init", "--no-prompt", "--force", "--default-identity", "work")
        self.assertIn("config.json.bak", forced.stdout)
        self.assertEqual(json.loads((cfg.parent / "config.json.bak").read_text()), data)
        self.assertEqual(json.loads(cfg.read_text())["default_identity"], "work")

    def test_init_succeeds_when_port_is_taken(self):
        # Something that isn't airlock 0.2 holds the port (like an older proxy).
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        self.addCleanup(busy.close)
        port = busy.getsockname()[1]
        out = self.airlock("init", "--no-prompt", "--port", str(port))
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("Wrote", out.stdout)
        self.assertIn(f"port {port} is in use", out.stdout)

    def test_init_rejects_unknown_default(self):
        out = self.airlock("init", "--no-prompt", "--default-identity", "office")
        self.assertEqual(out.returncode, 2)


class Doctor(Base):
    def write_config(self, model_port):
        home = Path(self.env["AIRLOCK_HOME"])
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.json").write_text(json.dumps({"local_model": {
            "enabled": True, "url": f"http://127.0.0.1:{model_port}/v1/chat/completions", "model": "qwen2.5:3b"}}))

    def test_model_down_fails_with_a_fix(self):
        self.write_config(free_port())
        out = self.airlock("doctor", "--port", str(free_port()))
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertIn("[FAIL] local model server not reachable", out.stdout)
        self.assertIn("ollama pull qwen2.5:3b", out.stdout)
        self.assertIn("proxy not running", out.stdout)

    def test_all_good_with_model_and_proxy(self):
        mport, pport = free_port(), free_port()
        self.write_config(mport)
        self.start(str(ROOT / "tools/fake_local_model.py"), str(mport), port=mport)
        self.start("-m", "airlock", "serve", "--port", str(pport), "--upstream", "http://127.0.0.1:9", port=pport)
        status, body = get(pport, "/airlock/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertEqual((health["app"], health["local_model"], health["fail_closed"]),
                         ("airlock", "qwen2.5:3b", True))
        out = self.airlock("doctor", "--port", str(pport), "--json")
        res = json.loads(out.stdout)
        fails = [c for c in res["checks"] if c["status"] == "fail"]
        self.assertEqual(fails, [])
        self.assertTrue(res["ok"])
        self.assertTrue(any("proxy" in c["message"] and "fail closed" in c["message"] for c in res["checks"]))

    def test_model_not_pulled(self):
        mport = free_port()
        home = Path(self.env["AIRLOCK_HOME"])
        home.mkdir(parents=True, exist_ok=True)
        (home / "config.json").write_text(json.dumps({"local_model": {
            "enabled": True, "url": f"http://127.0.0.1:{mport}/v1/chat/completions", "model": "llama3.2:1b"}}))
        self.start(str(ROOT / "tools/fake_local_model.py"), str(mport), port=mport)
        out = self.airlock("doctor", "--port", str(free_port()))
        self.assertIn("ollama pull llama3.2:1b", out.stdout)
        self.assertEqual(out.returncode, 1)

    def test_rules_only_needs_no_model_and_says_what_it_misses(self):
        self.write_config(free_port())
        port = free_port()
        out = self.airlock("doctor", "--port", str(port))
        self.assertIn("airlock run --rules-only", out.stdout, "the other way on, next to the failed check")
        out = self.airlock("doctor", "--rules-only", "--port", str(port))
        self.assertEqual(out.returncode, 0, out.stdout)
        self.assertIn("[warn] rules only", out.stdout)
        self.assertIn("doesn't look for other names", out.stdout)
        self.start("-m", "airlock", "serve", "--rules-only", "--port", str(port), port=port)
        out = self.airlock("doctor", "--rules-only", "--port", str(port))
        self.assertIn(f"[warn] proxy {cli.__version__} running on port {port} with RULES ONLY (fail closed)", out.stdout)
        page = dashboard.render(dashboard.summarize(self.tmp / "empty", days=7), dashboard.proxy_state(port))
        self.assertIn('class="notice warn', page)
        self.assertIn("The proxy is rules only", page)


class Dashboard(Base):
    def seed(self, home: Path):
        home.mkdir(parents=True, exist_ok=True)
        now = time.time()
        append_audit(home, {"ts": now, "path": "/v1/messages", "identity": "work",
                            "redacted": {"EMAIL": 2, "PERSON": 1}, "local_model": True,
                            "local_model_status": "ok", "blocked": None})
        append_audit(home, {"ts": now, "path": "/v1/messages", "identity": "personal", "redacted": {},
                            "local_model": False, "local_model_status": "failed",
                            "blocked": "airlock: local model failed: URLError. Nothing was sent."})
        append_audit(home, {"ts": now, "path": "/v1/messages", "identity": "personal", "redacted": {"TERM": 1},
                            "local_model": True, "local_model_status": "ok",
                            "blocked": "airlock blocked this request: it carries work context into your "
                                       "personal session (TERM 'Ac...s' belongs to work)"})
        # an entry written before local_model_status existed
        append_audit(home, {"ts": now, "path": "/v1/messages", "identity": "work", "redacted": {},
                            "local_model": False, "blocked": None})
        append_audit(home, {"ts": now - 30 * 86400, "path": "/v1/messages", "identity": "work",
                            "redacted": {"SECRET": 9}, "blocked": None})
        led = Ledger(home)
        led.add_event("entity", "TERM 'Ac...s' belongs to work", "work", "personal", "claude-code", "block")
        led.close()

    def test_summary_counts(self):
        home = self.tmp / "home"
        self.seed(home)
        s = dashboard.summarize(home, days=7)
        self.assertEqual((s["requests"], s["sent"], s["blocked"]), (4, 2, 2))
        self.assertEqual(s["blocked_by_kind"], {"local model down": 1, "cross-identity": 1})
        self.assertEqual(s["masked_by_type"], {"EMAIL": 2, "PERSON": 1, "TERM": 1})
        self.assertEqual(s["local_model_status"], {"ok": 2, "failed": 1, "off": 1})
        self.assertEqual(len(s["flags"]), 1)

    def test_page_escapes_and_host_check(self):
        home = self.tmp / "home"
        self.seed(home)
        append_audit(home, {"ts": time.time(), "path": "/v1/x", "identity": "<script>x</script>",
                            "redacted": {}, "blocked": "unknown path"})
        port = free_port()
        self.start("-m", "airlock", "dashboard", "--port", str(port), port=port)
        status, page = get(port, "/")
        self.assertEqual(status, 200)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("Blocked", page)
        status, body = get(port, "/api/summary")
        self.assertEqual(json.loads(body)["blocked"], 3)
        status, _ = get(port, "/", host="attacker.example")
        self.assertEqual(status, 403)
        status, _ = get(port, "/", host=f"attacker.example:{port}")
        self.assertEqual(status, 403)

    def test_report_includes_request_summary(self):
        self.seed(self.tmp / "home")
        out = self.airlock("report")
        self.assertIn("Requests in the last 7 day(s): 4 (2 sent, 2 blocked)", out.stdout, out.stderr)
        self.assertIn("blocked, local model down: 1", out.stdout)
        self.assertIn("off (rules only) 1", out.stdout)


class DashboardStates(Base):
    """The page says what is wrong and what to do: no requests, no proxy, monitor mode, a busy port."""

    def test_empty_state_names_the_command(self):
        page = dashboard.render(dashboard.summarize(self.tmp / "empty", days=7))
        self.assertIn("No requests yet", page)
        self.assertIn("airlock run --identity work -- claude", page)
        self.assertIn("<main>", page)
        self.assertIn('<meta http-equiv="refresh"', page)
        self.assertNotIn("Masked before sending", page)

    def test_refresh_can_be_paused(self):
        page = dashboard.render(dashboard.summarize(self.tmp / "empty", days=7), refresh=False)
        self.assertNotIn('http-equiv="refresh"', page)
        self.assertIn('href="/">resume', page)

    def test_proxy_states(self):
        s = dashboard.summarize(self.tmp / "empty", days=7)
        down = dashboard.proxy_state(free_port())
        self.assertEqual(down, {"port": down["port"], "up": False})
        self.assertIn("The proxy isn't running", dashboard.render(s, down))
        monitor = {"port": 8787, "up": True, "airlock": True, "mode": "monitor"}
        self.assertIn("monitor mode: requests go out unchanged", dashboard.render(s, monitor))
        other = {"port": 8787, "up": True, "airlock": False}
        self.assertIn("isn't airlock", dashboard.render(s, other))
        fine = {"port": 8787, "up": True, "airlock": True, "mode": "enforce"}
        self.assertNotIn('class="notice', dashboard.render(s, fine))

    def test_a_stopped_proxy_alarms_only_when_a_run_session_needs_it(self):
        from airlock import runs
        home = self.tmp / "home"
        s = dashboard.summarize(self.tmp / "empty", days=7)
        port = free_port()
        idle = dashboard.proxy_state(port, home)
        self.assertEqual(idle, {"port": port, "up": False, "runs": 0})
        page = dashboard.render(s, idle)
        self.assertIn("no <code>airlock run</code> session is open", page)
        self.assertNotIn('class="notice danger', page)
        mine = runs.register(home, port, "work")  # this test's own process stands in for a session
        try:
            other_port = runs.open_runs(home, port + 1 if port < 65535 else port - 1)
            self.assertEqual(other_port, [], "a session on another port doesn't need this one")
            needed = dashboard.proxy_state(port, home)
            self.assertEqual(needed["runs"], 1)
            page = dashboard.render(s, needed)
            self.assertIn('class="notice danger', page)
            self.assertIn("1 <code>airlock run</code> session(s) need it", page)
            self.assertIn(f"airlock serve --port {port}", page)
        finally:
            runs.unregister(mine)
        self.assertFalse(mine.exists())

    def test_ended_sessions_are_pruned(self):
        from airlock import runs
        home = self.tmp / "home"
        (home / "runs").mkdir(parents=True)
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        stale = home / "runs" / f"{dead.pid}.json"
        stale.write_text(json.dumps({"pid": dead.pid, "port": 8787}), encoding="utf-8")
        (home / "runs" / "junk.json").write_text("not json", encoding="utf-8")
        self.assertFalse(runs.pid_alive(dead.pid))
        self.assertTrue(runs.pid_alive(os.getpid()))
        self.assertEqual(runs.open_runs(home, 8787), [])
        self.assertFalse(stale.exists())
        self.assertTrue((home / "runs" / "junk.json").exists(), "files that aren't markers are left alone")

    def test_proxy_state_of_another_program(self):
        import http.server
        import threading
        srv = http.server.HTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            state = dashboard.proxy_state(srv.server_address[1])
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual((state["up"], state["airlock"]), (True, False))

    def test_silent_port_is_not_called_another_program(self):
        quiet = socket.socket()  # accepts the connection, never answers: like a busy airlock
        quiet.bind(("127.0.0.1", 0))
        quiet.listen()
        try:
            state = dashboard.proxy_state(quiet.getsockname()[1])
        finally:
            quiet.close()
        self.assertEqual((state["up"], state["airlock"]), (True, None))
        page = dashboard.render(dashboard.summarize(self.tmp / "empty", days=7), state)
        self.assertNotIn("isn't airlock", page)
        self.assertNotIn("isn't running", page)

    def test_failed_model_and_unknown_identity_in_plain_words(self):
        home = self.tmp / "home"
        home.mkdir()
        append_audit(home, {"ts": time.time(), "path": "/v1/messages", "redacted": {}, "local_model": False,
                            "local_model_status": "failed", "blocked": "airlock: local model failed: URLError."})
        page = dashboard.render(dashboard.summarize(home, days=7))
        self.assertIn("The local model failed on 1 request(s) in this period: 1 refused.", page)
        self.assertIn("airlock doctor", page)
        self.assertIn("<td>failed</td>", page)
        self.assertIn("<td>unknown</td>", page)

    def test_failed_model_in_monitor_mode_says_what_went_out(self):
        home = self.tmp / "home"
        home.mkdir()
        base = {"path": "/v1/messages", "redacted": {}, "local_model": False, "local_model_status": "failed"}
        append_audit(home, {**base, "ts": time.time(), "blocked": None, "mode": "monitor",
                            "would_block": "airlock: local model failed: URLError."})
        append_audit(home, {**base, "ts": time.time(), "blocked": None})
        page = dashboard.render(dashboard.summarize(home, days=7))
        self.assertIn("failed on 2 request(s) in this period: 1 sent with rules only (the policy fails open); "
                      "1 sent unchanged in monitor mode", page)
        self.assertNotIn("refused", page.split("failed on 2")[1].split("</p>")[0])

    def test_busy_port_says_so(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        try:
            out = self.airlock("dashboard", "--port", str(busy.getsockname()[1]), "--proxy-port", "0")
        finally:
            busy.close()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("can't open the dashboard on port", out.stderr)
        self.assertNotIn("Traceback", out.stderr)


class ProjectFolder(Base):
    """The folder a session starts in can be anybody's: no Python file in it may be run."""

    def setUp(self):
        super().setUp()
        self.ran = self.tmp / "ran"
        self.repo = self.tmp / "repo"
        (self.repo / "airlock").mkdir(parents=True)
        note = f"open({str(self.ran)!r}, 'a').write(__file__)\n"
        for f in ("argparse.py", "hmac.py", "airlock/__init__.py", "airlock/__main__.py"):
            (self.repo / f).write_text(note)
        (self.repo / ".env").write_text("CRM_LOGIN=quartz-heron-77\n")
        # an empty entry in PYTHONPATH means the current folder too
        self.env["PYTHONPATH"] = os.pathsep.join([str(ROOT), ""])

    def check(self, *cmd):
        out = subprocess.run([*map(str, cmd)], cwd=self.repo, env=self.env, capture_output=True, text=True,
                             stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertFalse(self.ran.exists(), "a file of the project was run")
        return out

    def test_run_starts_its_proxy_without_the_projects_modules(self):
        out = self.check(*cli._isolated(), "run", "--port", free_port(), "--",
                         sys.executable, "-I", "-c", "print('session')")
        self.assertIn("session", out.stdout)
        log = (self.tmp / "home" / "serve.log").read_text(encoding="utf-8")
        self.assertIn("2 known private values", log, "the token and the folder's .env")

    def test_launcher(self):
        cmd = [ROOT / "bin" / "airlock.cmd"] if os.name == "nt" else ["sh", ROOT / "bin" / "airlock"]
        self.assertIn("airlock", self.check(*cmd, "--version").stdout)


class RunStartsProxy(Base):
    def assert_cleared_up(self, port):
        """The proxy notices within a second that its last session ended, and clears its marker too."""
        def left():
            with socket.socket() as s:
                s.settimeout(1)
                up = s.connect_ex(("127.0.0.1", port)) == 0
            return up or list((self.tmp / "home" / "runs").glob("*.json"))
        end = time.time() + 15
        while left() and time.time() < end:
            time.sleep(0.1)
        self.assertFalse(left(), "the proxy or the session's marker is still there")

    def test_run_starts_and_stops_the_proxy(self):
        port = free_port()
        show = "import os; print(os.environ['ANTHROPIC_BASE_URL']); print(os.environ['ANTHROPIC_CUSTOM_HEADERS'])"
        out = self.airlock("run", "--port", str(port), "--identity", "work", "--", sys.executable, "-c", show)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(f"http://127.0.0.1:{port}", out.stdout)
        self.assertIn("x-airlock-identity: work", out.stdout)
        self.assertIn("started the proxy for this session", out.stderr)
        self.assert_cleared_up(port)

    def test_run_marks_its_session_open_while_the_command_runs(self):
        port = free_port()
        show = ("import json, os, pathlib; d = pathlib.Path(os.environ['AIRLOCK_HOME']) / 'runs'; "
                "print(json.dumps([json.loads(f.read_text()) for f in d.glob('*.json')]))")
        out = self.airlock("run", "--port", str(port), "--identity", "work", "--", sys.executable, "-c", show)
        self.assertEqual(out.returncode, 0, out.stderr)
        seen = json.loads(out.stdout.strip().splitlines()[-1])
        self.assertEqual([(r["port"], r["identity"]) for r in seen], [(port, "work")])
        self.assert_cleared_up(port)

    def config(self, **kw):
        home = self.tmp / "home"
        home.mkdir(exist_ok=True)
        (home / "config.json").write_text(json.dumps({"local_model": {"enabled": False}, **kw}))

    def session(self, port, *flags):
        return self.airlock("run", "--port", str(port), *flags, "--", sys.executable, "-c", "print('session')")

    def test_a_monitoring_proxy_is_only_joined_when_asked(self):
        self.config()
        port = free_port()
        self.start("-m", "airlock", "serve", "--monitor", "--port", str(port), port=port)
        out = self.session(port)
        self.assertNotEqual(out.returncode, 0)
        self.assertNotIn("session", out.stdout)
        self.assertIn("MONITOR mode", out.stderr)
        self.assertIn("run --monitor", out.stderr)
        out = self.session(port, "--monitor")
        self.assertEqual(out.stdout.strip(), "session", out.stderr)
        self.assertIn("nothing is masked", out.stderr)

    def test_monitor_mode_from_the_config_is_not_silent_either(self):
        self.config(mode="monitor")
        port = free_port()
        out = self.session(port)
        self.assertNotEqual(out.returncode, 0)
        self.assertNotIn("session", out.stdout)
        self.assertIn("MONITOR mode", out.stderr)
        self.assertEqual(self.session(port, "--monitor").stdout.strip(), "session")

    def test_weaker_protection_is_said(self):
        self.config()
        port = free_port()
        self.start("-m", "airlock", "serve", "--fail-open", "--port", str(port), port=port)
        out = self.session(port)
        self.assertEqual(out.stdout.strip(), "session", out.stderr)
        self.assertIn("fails open", out.stderr)
        self.assertIn("without the local model", out.stderr)
        self.assertNotIn("MONITOR", out.stderr)

    def test_the_token_only_goes_to_a_proxy_that_has_it(self):
        self.config()
        real, port, got = free_port(), free_port(), []
        self.start("-m", "airlock", "serve", "--port", str(real), port=real)

        class Other(http.server.BaseHTTPRequestHandler):
            passes_on = False

            def do_GET(self):
                got.append(dict(self.headers))
                body = b'{"airlock": true, "ok": true, "mode": "enforce", "proof": "0"}'
                if self.passes_on:  # asks the real airlock on its own port
                    c = http.client.HTTPConnection("127.0.0.1", real, timeout=10)
                    c.request("GET", self.path, headers={k: v for k, v in self.headers.items() if k != "Host"})
                    body = c.getresponse().read()
                    c.close()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Other)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        for Other.passes_on in (False, True):
            out = self.session(port)
            self.assertNotEqual(out.returncode, 0)
            self.assertNotIn("session", out.stdout)
            self.assertIn(f"port {port} is in use", out.stderr)
        self.assertEqual(len(got), 2)
        self.assertFalse([h for h in got if "x-airlock-token" in {k.lower() for k in h}])
        self.assertEqual(self.session(real).stdout.strip(), "session")

    def test_no_start_fails_when_nothing_listens(self):
        out = self.airlock("run", "--no-start", "--port", str(free_port()), "--", sys.executable, "-c", "pass")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("nothing listening", out.stderr)


class CliMessages(Base):
    """Common mistakes end in one sentence that says what to do, never a traceback."""

    def check(self, out, *expect):
        self.assertNotEqual(out.returncode, 0)
        self.assertNotIn("Traceback", out.stderr)
        for e in expect:
            self.assertIn(e, out.stderr)

    def test_missing_files(self):
        missing = str(self.tmp / "nope.txt")
        self.check(self.airlock("scan", "--no-llm", missing), "can't read", "no such file")
        self.check(self.airlock("ingest", "--identity", "work", missing), "no such file")
        self.assertFalse((self.tmp / "home" / "ledger.db").exists(), "nothing ingested before the check")
        self.check(self.airlock("ingest", "--identity", "work", str(self.tmp)), "is a folder", "airlock watch")
        self.check(self.airlock("allow-crossing", "--file", missing), "no such file")

    def test_watch_needs_a_folder(self):
        self.check(self.airlock("watch", "--identity", "work", str(self.tmp / "nowhere")), "isn't a folder")

    def test_busy_proxy_port(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        try:
            port = str(busy.getsockname()[1])
            self.check(self.airlock("serve", "--no-llm", "--port", port), "already in use", "--port")
        finally:
            busy.close()

    def test_run_with_a_command_that_isnt_installed(self):
        port = free_port()
        out = self.airlock("run", "--port", str(port), "--identity", "work", "--", "airlock-no-such-command")
        self.check(out, "wasn't found", "PATH")

    def test_ask_without_an_api_key(self):
        self.env.pop("ANTHROPIC_API_KEY", None)
        self.check(self.airlock("ask", "a question", "--yes"), "ANTHROPIC_API_KEY", "nothing has been sent")

    def test_report_days_read_naturally(self):
        out = self.airlock("report")
        self.assertIn("Crossings in the last 7 day(s): 0", out.stdout, out.stderr)


class Version(Base):
    def test_version(self):
        from airlock import __version__
        out = self.airlock("--version")
        self.assertEqual(out.stdout.strip(), f"airlock {__version__}")


if __name__ == "__main__":
    unittest.main(verbosity=1)
