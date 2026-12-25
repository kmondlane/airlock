"""Several `airlock run` sessions on one port. Real processes, on any OS.

  python3 tests/test_shared_port.py

Covers: closing or killing one session leaves the others a working proxy, whichever goes first;
the proxy stops when the last one is gone; and no session is ever filtered under settings it
didn't start with, not even by a proxy that takes over its port later.
"""
import http.client
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

SECRET = "sk-ant-" + "Q7x" * 10

# what stands in for Claude Code: it tells the test how it was told to reach the API, then stays open
_CLAUDE = """
import json, os, pathlib, sys, time
me = pathlib.Path(sys.argv[1])
me.with_suffix(".tmp").write_text(json.dumps({"url": os.environ["ANTHROPIC_BASE_URL"], "pid": os.getpid(),
                                              "headers": os.environ["ANTHROPIC_CUSTOM_HEADERS"]}))
os.replace(me.with_suffix(".tmp"), me)
while not me.with_suffix(".close").exists():
    time.sleep(0.05)
"""


class Api(http.server.BaseHTTPRequestHandler):
    """Stands in for api.anthropic.com and keeps what reaches it."""
    protocol_version = "HTTP/1.1"
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        Api.seen.append((dict(self.headers), body))
        out = json.dumps({"type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


def wait_for(what, timeout=30.0):
    end = time.time() + timeout
    while time.time() < end:
        if what():
            return True
        time.sleep(0.05)
    return False


class Session:
    """One `airlock run`, open until it is closed or killed."""

    def __init__(self, test, *args, cwd=None, python=sys.executable):
        self.file = Path(tempfile.mkdtemp(dir=test.tmp)) / "session.json"
        with open(self.file.with_suffix(".err"), "wb") as err:
            self.proc = subprocess.Popen(
                [python, "-m", "airlock", *test.config, "run", "--port", str(test.port), *args, "--",
                 sys.executable, "-c", _CLAUDE, str(self.file)],
                cwd=cwd or test.tmp, env=test.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=err, start_new_session=os.name == "posix")
        test.addCleanup(self.close)

    @property
    def err(self):
        return self.file.with_suffix(".err").read_text(encoding="utf-8", errors="replace")

    def opened(self):
        """True once the command runs, False if `airlock run` stopped before that."""
        wait_for(lambda: self.file.exists() or self.proc.poll() is not None, 60)
        if not self.file.exists():
            return False
        self.told = json.loads(self.file.read_text())
        self.port = int(self.told["url"].rsplit(":", 1)[1])
        self.headers = dict(line.split(": ", 1) for line in self.told["headers"].splitlines())
        return True

    def ask(self, text=f"my key is {SECRET}"):
        """A request as Claude Code would send it: (status, answer), or (0, why) if nothing answers."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            c.request("POST", "/v1/messages", json.dumps({"messages": [{"role": "user", "content": text}]}),
                      {**self.headers, "Content-Type": "application/json"})
            r = c.getresponse()
            return r.status, r.read().decode()
        except (OSError, http.client.HTTPException) as e:
            return 0, repr(e)
        finally:
            c.close()

    def close(self):
        """The command ends by itself, as when you quit Claude Code."""
        self.file.with_suffix(".close").touch()
        self.proc.wait(30)

    def kill(self):
        """Only the `airlock run` process, with no chance to clean up."""
        self.proc.kill()
        self.proc.wait(30)

    def kill_all(self):
        """Everything it started, as when a terminal is closed or an editor ends its terminal."""
        if os.name == "posix":
            os.killpg(self.proc.pid, signal.SIGKILL)
        else:
            subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"], capture_output=True)
        self.proc.wait(30)


class Shared(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="airlock-port-"))
        self.api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        self.api.daemon_threads = True
        threading.Thread(target=self.api.serve_forever, daemon=True).start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)
        Api.seen = []
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.config = []
        self.env = dict(os.environ, PYTHONPATH=str(ROOT), AIRLOCK_HOME=str(self.home),
                        AIRLOCK_UPSTREAM=f"http://127.0.0.1:{self.api.server_port}")
        self.write_config()
        self.port = free_port()

    def write_config(self, path=None, **changes):
        (path or self.home / "config.json").write_text(json.dumps({
            "default_identity": "personal", "local_model": {"enabled": False}, "desktop_notifications": False,
            "identities": {"work": {"denylist": ["Bluefin"]}, "personal": {"denylist": ["Marigold"]}}, **changes}),
            encoding="utf-8")

    def open(self, *args, **kw):
        s = Session(self, *args, **kw)
        self.assertTrue(s.opened(), s.err)
        return s

    def refused(self, *args, **kw):
        """`airlock run` stops before the command starts; returns what it said."""
        s = Session(self, *args, **kw)
        self.assertFalse(s.opened(), "the session started")
        self.assertNotEqual(s.proc.returncode, 0)
        self.assertNotIn("Traceback", s.err)
        return s.err

    def works(self, s, msg=""):
        Api.seen.clear()
        status, answer = s.ask()
        self.assertEqual(status, 200, f"{msg}: {answer}")
        self.assertEqual(len(Api.seen), 1)
        headers, body = Api.seen[0]
        self.assertNotIn(SECRET, body)
        self.assertIn("[[", body)
        self.assertEqual([h for h in headers if h.lower().startswith("x-airlock")], [], "airlock's own headers left")

    def proxy_pid(self, s):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            c.request("GET", "/_airlock/check", headers=s.headers)
            return json.loads(c.getresponse().read())["pid"]
        finally:
            c.close()

    def end_proxy(self, s):
        """The proxy itself dies, under open sessions."""
        os.kill(self.proxy_pid(s), signal.SIGTERM)  # on Windows this is TerminateProcess
        self.assertTrue(wait_for(lambda: not listening(self.port)))

    def assert_gone(self):
        self.assertTrue(wait_for(lambda: not listening(self.port), 15), "the proxy is still there, and nothing needs it")


class Closing(Shared):
    def each_way(self, first):
        for how in ("close", "kill", "kill_all"):
            with self.subTest(how=how):
                self.port = free_port()
                sessions = [self.open() for _ in range(3)]
                while sessions:
                    getattr(sessions.pop(first), how)()
                    time.sleep(1.5)  # longer than the proxy takes to notice
                    for s in sessions:
                        self.works(s, f"after one session went ({how}), {len(sessions)} left")
                self.assert_gone()

    def test_the_first_one_opened_goes_first(self):
        """The reported problem."""
        self.each_way(0)

    def test_the_last_one_opened_goes_first(self):
        self.each_way(-1)

    def test_requests_during_the_change_all_arrive_filtered(self):
        first, stays = self.open(), self.open()
        got, stop = [], threading.Event()

        def keep_asking():
            while not stop.is_set():
                got.append(stays.ask())
        t = threading.Thread(target=keep_asking)
        t.start()
        try:
            for _ in range(3):
                time.sleep(0.3)
                first.close()
                time.sleep(1.2)
                first = self.open()
        finally:
            stop.set()
            t.join()
        self.assertGreater(len(got), 20)
        self.assertEqual([g for g in got if g[0] != 200], [])
        self.assertEqual(len(Api.seen), len(got))
        self.assertEqual([b for _, b in Api.seen if SECRET in b or "[[" not in b], [])

    def test_a_folder_a_closed_session_worked_in_can_be_removed(self):
        """Windows won't remove a folder that a running program works in."""
        folder = self.tmp / "project"
        folder.mkdir()
        first, stays = self.open(cwd=folder), self.open()
        first.close()
        folder.rmdir()
        self.works(stays)


    def test_in_a_virtual_environment(self):
        """How pipx installs airlock. On Windows its python.exe is a small program that starts the real one
        and takes it along when it ends."""
        venv = self.tmp / "venv"
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)], check=True)
        python = str(venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
        for how in ("close", "kill", "kill_all"):
            with self.subTest(how=how):
                self.port = free_port()
                first, stays = self.open(python=python), self.open(python=python)
                getattr(first, how)()
                time.sleep(1.5)
                self.works(stays)
                stays.close()
                self.assert_gone()


class Folders(Shared):
    """A session's .env files count from its first request on, whoever started the proxy."""

    def first_request(self, name="project"):
        folder = self.tmp / name
        folder.mkdir()
        (folder / ".env").write_text("DB_PASSWORD=correcthorsebattery\n")
        s = self.open(cwd=folder)
        Api.seen.clear()
        # like Claude Code's first one, which asks for a title: your prompt, and not a word on the folder
        self.assertEqual(s.ask("why does correcthorsebattery not log me in?")[0], 200)
        headers, body = Api.seen[0]
        self.assertNotIn("correcthorsebattery", body)
        self.assertEqual([h for h in headers if h.lower().startswith("x-airlock")], [])

    def elsewhere(self):
        folder = self.tmp / "elsewhere"
        folder.mkdir()
        return folder

    def test_joining_another_session(self):
        self.open(cwd=self.elsewhere())
        self.first_request()

    def test_joining_your_own_serve(self):
        p = subprocess.Popen([sys.executable, "-m", "airlock", "serve", "--port", str(self.port)], cwd=self.elsewhere(),
                             env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait, 30)
        self.addCleanup(p.kill)
        self.assertTrue(wait_for(lambda: listening(self.port)))
        self.first_request()

    def test_a_folder_name_no_header_can_hold(self):
        self.open(cwd=self.elsewhere())
        self.first_request("50% caf\u00e9 \u65e5\u672c")


class Starting(Shared):
    def test_together_on_one_port(self):
        for _ in range(3):
            self.port = free_port()
            sessions = [Session(self) for _ in range(4)]
            for s in sessions:
                self.assertTrue(s.opened(), s.err)
            self.assertEqual(len({self.proxy_pid(s) for s in sessions}), 1, "one proxy for all of them")
            for s in sessions:
                self.works(s)
            for s in sessions[:-1]:
                s.close()
            time.sleep(1.5)
            self.works(sessions[-1])
            sessions[-1].close()
            self.assert_gone()

    def test_as_the_last_one_leaves(self):
        before = self.open()
        for i in range(8):
            before.close()
            time.sleep(i * 0.1)  # some land before the proxy stops, some while it does, some after
            before = self.open()
            self.works(before)

    def test_two_proxies_cannot_have_one_port(self):
        from airlock.proxy import _Server
        one = _Server(("127.0.0.1", 0), BaseHTTPRequestHandler)
        try:
            with self.assertRaises(OSError):
                _Server(("127.0.0.1", one.server_port), BaseHTTPRequestHandler).server_close()
        finally:
            one.server_close()


    def test_nobody_is_let_in_once_the_proxy_is_stopping(self):
        from airlock.runs import Sessions
        gone = subprocess.Popen([sys.executable, "-c", ""])
        gone.wait(30)
        s = Sessions(gone.pid)
        self.assertFalse(any(s.add(x) for x in ("me", "", None, "0", "9" * 30)))
        self.assertTrue(s.over())
        self.assertFalse(s.add(str(os.getpid())))
        self.assertTrue(s.over())
        s = Sessions(gone.pid)
        self.assertTrue(s.add(str(os.getpid())))
        self.assertFalse(s.over())


class Settings(Shared):
    def test_a_session_does_not_join_one_in_monitor_mode(self):
        """It would send everything unchanged while its owner thinks it is filtered."""
        self.open("--monitor")
        said = self.refused()
        self.assertIn("monitor mode", said)
        self.assertIn("--port", said)

    def test_a_monitor_session_does_not_join_a_filtering_one(self):
        s = self.open()
        self.assertIn("--port", self.refused("--monitor"))
        self.works(s)

    def test_other_settings_do_not_join(self):
        s = self.open()
        self.write_config(identities={"work": {"denylist": ["Bluefin", "Kestrel"]}, "personal": {}})
        self.assertIn("other settings", self.refused(), "the config changed since")
        self.write_config()
        self.open()
        self.write_config(self.tmp / "other.json", fail_closed=False)
        self.config = ["--config", str(self.tmp / "other.json")]
        self.assertIn("other settings", self.refused(), "another --config")
        self.works(s)

    def test_the_allow_list_and_rules_are_reread_so_they_do_not_matter(self):
        s = self.open()
        self.write_config(allow=["Ada"], custom_rules=[{"name": "ticket", "pattern": "ACME-[0-9]+"}])
        self.open()
        Api.seen.clear()
        s.ask("see ACME-123")
        self.assertNotIn("ACME-123", Api.seen[0][1])

    def test_a_session_that_names_no_settings_is_refused(self):
        """Set up by hand, or by an older airlock: it can't know whose proxy this is."""
        s = self.open()
        for h in ("x-airlock-settings", "x-airlock-pid"):
            kept, s.headers = s.headers, {k: v for k, v in s.headers.items() if k != h}
            Api.seen.clear()
            status, answer = s.ask()
            self.assertEqual((status, Api.seen), (403, []))
            self.assertNotIn("other settings", answer)
            s.headers = kept
        self.works(s)

    def test_another_airlock_folder_does_not_join(self):
        s = self.open()
        self.env["AIRLOCK_HOME"] = str(self.tmp / "home2")
        self.refused()
        self.works(s)

    def test_each_session_keeps_its_own_identity(self):
        work, personal = self.open("--identity", "work"), self.open("--identity", "personal")
        for first in (True, False):
            self.assertEqual(work.ask("about Bluefin")[0], 200)
            self.assertEqual(personal.ask("about Marigold")[0], 200)
            for s, other in ((work, "Marigold"), (personal, "Bluefin")):
                status, answer = s.ask(f"about {other}")
                self.assertEqual(status, 400, answer)
            if first:
                work.close()
                time.sleep(1.5)
                work = self.open("--identity", "work")

    def test_a_later_proxy_with_other_settings_does_not_serve_an_open_session(self):
        """The proxy dies, and the next one on the port only monitors: nothing may go out unfiltered."""
        stays = self.open()
        self.end_proxy(stays)
        self.assertEqual(stays.ask()[0], 0, "with no proxy, nothing answers")
        self.open("--monitor")
        Api.seen.clear()
        status, answer = stays.ask()
        self.assertEqual((status, Api.seen), (403, []), answer)
        self.assertIn("Nothing was sent", answer)

    def test_a_later_proxy_with_the_same_settings_does(self):
        stays = self.open()
        self.end_proxy(stays)
        again = self.open()
        self.works(stays)
        again.close()
        time.sleep(1.5)
        self.works(stays, "it is one of the new proxy's sessions now")
        stays.close()
        self.assert_gone()


class RulesOnly(Shared):
    """`airlock run --rules-only`, where the config expects a local model and none is running."""

    def setUp(self):
        super().setUp()
        self.model = {"enabled": True, "url": f"http://127.0.0.1:{free_port()}/v1/chat/completions"}
        self.write_config(local_model=self.model)

    def test_it_protects_without_a_model(self):
        folder = self.tmp / "project"
        folder.mkdir()
        (folder / ".env").write_text("DB_PASSWORD=correcthorsebattery\n")
        s = self.open("--rules-only", cwd=folder)
        self.works(s)
        Api.seen.clear()
        status, answer = s.ask(f"Marigold uses correcthorsebattery and {SECRET}")
        self.assertEqual(status, 200, answer)
        for private in ("Marigold", "correcthorsebattery", SECRET):
            self.assertNotIn(private, Api.seen[0][1])

    def test_it_says_what_it_does_not_look_for(self):
        self.assertIn("RULES ONLY", self.open("--rules-only").err)
        self.assertIn("doesn't look for other names", self.open("--rules-only").err, "also when it joins")

    def test_without_it_a_missing_model_still_refuses(self):
        s = self.open()
        self.assertNotIn("RULES ONLY", s.err)
        status, answer = s.ask()
        self.assertEqual((status, Api.seen), (400, []), answer)
        self.assertIn("local model not running", answer)

    def test_the_two_kinds_do_not_join_each_other(self):
        for first, second, why in (("--rules-only",), (), "is rules only"), ((), ("--rules-only",), "uses the local model"):
            with self.subTest(first=first):
                self.port = free_port()
                self.open(*first)
                said = self.refused(*second)
                self.assertIn(why, said)
                self.assertIn("--port", said)

    def test_a_later_rules_only_proxy_does_not_serve_an_open_full_session(self):
        stays = self.open()
        self.end_proxy(stays)
        self.open("--rules-only")
        Api.seen.clear()
        status, answer = stays.ask()
        self.assertEqual((status, Api.seen), (403, []), answer)

    def test_a_model_turned_off_in_the_config_is_the_same_thing(self):
        self.write_config(local_model={**self.model, "enabled": False})
        self.open("--rules-only")
        self.works(self.open())

    def test_your_own_serve_is_used_and_the_difference_said(self):
        for flags, session, why in (("--rules-only",), (), "is rules only"), ((), ("--rules-only",), "uses the local model"):
            with self.subTest(serve=flags):
                self.port = free_port()
                p = subprocess.Popen([sys.executable, "-m", "airlock", "serve", "--port", str(self.port), *flags],
                                     cwd=self.tmp, env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                self.addCleanup(p.wait, 30)
                self.addCleanup(p.kill)
                self.assertTrue(wait_for(lambda: listening(self.port)))
                self.assertIn(why, self.open(*session).err)


class ProjectFolder(Shared):
    def test_no_file_of_the_project_is_run(self):
        """Both processes that start a proxy leave the folder of the session out of Python's search."""
        from airlock import __main__ as airlock_main
        ran, repo = self.tmp / "ran", self.tmp / "repo"
        (repo / "airlock").mkdir(parents=True)
        for f in ("argparse.py", "hmac.py", "airlock/__init__.py", "airlock/__main__.py"):
            (repo / f).write_text(f"open({str(ran)!r}, 'a').write(__file__)\n", encoding="utf-8")
        p = subprocess.run([*airlock_main._isolated(), "run", "--port", str(self.port), "--",
                            sys.executable, "-I", "-c", "print('session')"], cwd=repo, stdin=subprocess.DEVNULL,
                           env=dict(self.env, PYTHONPATH=os.pathsep.join([str(ROOT), ""])), capture_output=True,
                           text=True, timeout=60)
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "session"), p.stderr)
        self.assertFalse(ran.exists(), "a file of the project was run")


class OwnServe(Shared):
    """`airlock serve` in a terminal is yours: it takes any session and stops when you stop it."""

    def serve(self, *args):
        p = subprocess.Popen([sys.executable, "-m", "airlock", "serve", "--port", str(self.port), *args], cwd=self.tmp,
                             env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait, 30)
        self.addCleanup(p.kill)
        self.assertTrue(wait_for(lambda: listening(self.port)))
        return p

    def test_it_outlives_its_sessions(self):
        self.serve()
        s = self.open()
        self.works(s)
        self.assertNotIn("settings", s.err)
        s.close()
        time.sleep(1.5)
        self.assertTrue(listening(self.port))

    def test_run_says_when_its_settings_differ(self):
        p = self.serve("--no-llm", "--warn")
        self.assertIn("other settings", self.open().err)
        p.kill()
        p.wait(30)
        self.serve("--monitor")
        self.assertIn("MONITOR mode", self.refused())  # protection is never off without the user asking
        self.assertIn("MONITOR mode", self.open("--monitor").err)

    def test_a_monitor_run_after_it_does_not_take_over_its_sessions(self):
        p = self.serve()
        stays = self.open()
        p.kill()
        p.wait(30)
        self.open("--monitor")
        Api.seen.clear()
        status, answer = stays.ask()
        self.assertEqual((status, Api.seen), (403, []), answer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
