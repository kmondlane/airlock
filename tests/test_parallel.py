"""Sessions that start, or run, at the same moment. Real processes, on any OS.

  python3 tests/test_parallel.py

Covers: several `airlock run` started at once in a new airlock folder all start and share one
key and one token; a key file is never read half-written and never replaced; and lines that
several processes add to serve.log and audit.jsonl at the same time all arrive whole.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import config, osutil  # noqa: E402
from airlock.ledger import Ledger  # noqa: E402

# each child says it is ready, then waits for the "go" file, so all of them act at the same moment
_WAIT = """
import json, os, pathlib, sys, time
home, go, me = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
def ready():
    pathlib.Path(f"{go}.{me}").touch()
    while not go.exists():
        time.sleep(0.0005)
"""

_FIRST_START = _WAIT + """
import hashlib
from airlock import config
from airlock.ledger import Ledger
ready()
led = Ledger(home)
led.record_entity(led.fp("made-up value"), "TERM", "session " + me, "test")
print(hashlib.sha256(led.key).hexdigest(), hashlib.sha256(config.proxy_token(home).encode()).hexdigest())
"""

_AUDIT = _WAIT + """
from airlock.ledger import append_audit
ready()
for i in range(300):
    append_audit(home, {"ts": 1.0, "who": me, "n": i, "pad": "x" * (i * 37 % 900)})
"""

# a session's command: requests without the token, each of which the proxy logs as one line
_ASK = """
import http.client, os, urllib.parse
port = urllib.parse.urlsplit(os.environ["ANTHROPIC_BASE_URL"]).port
for i in range(60):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    c.request("GET", "/nothing-here")
    c.getresponse().read()
    c.close()
"""


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


class Together(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="airlock-parallel-"))
        self.env = dict(os.environ, PYTHONPATH=str(ROOT))

    def together(self, code, home, n):
        """Run `code` in n processes that all start their work at the same moment."""
        go = Path(tempfile.mkdtemp(dir=self.tmp)) / "go"
        procs = [subprocess.Popen([sys.executable, "-c", code, str(home), str(go), str(i)], cwd=self.tmp, env=self.env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for i in range(n)]
        deadline = time.time() + 60
        while len(list(go.parent.glob("go.*"))) < n and time.time() < deadline:
            time.sleep(0.01)
        go.touch()
        done = [p.communicate(timeout=120) for p in procs]
        failed = [err for p, (_, err) in zip(procs, done) if p.returncode]
        self.assertEqual(len(failed), 0, f"{len(failed)} of {n} processes failed; the first:\n{failed[:1]}")
        return [out.strip() for out, _ in done]


class Sessions(Together):
    def test_processes_starting_together_share_one_key_and_token(self):
        for round_ in range(12):
            home = self.tmp / f"home{round_}"
            got = set(self.together(_FIRST_START, home, 8))
            key, token = (home / "key").read_bytes(), (home / "token").read_bytes()
            self.assertEqual(got, {f"{hashlib.sha256(key).hexdigest()} {hashlib.sha256(token).hexdigest()}"})
            self.assertEqual((len(key), len(token)), (32, 64))
            self.assertEqual({p.name for p in home.iterdir()}, {"key", "token", "ledger.db"}, "nothing left behind")
            if os.name == "posix":
                self.assertEqual({(home / f).stat().st_mode & 0o777 for f in ("key", "token")}, {0o600})
            led = Ledger(home)
            try:  # every session's record is there, under the fingerprint the shared key gives
                self.assertEqual(len(led.entity_owners(led.fp("made-up value"), exclude="")), 8)
            finally:
                led.close()

    def test_runs_started_together_in_a_new_folder(self):
        """The reported crash, with the real command."""
        home = self.tmp / "home"
        home.mkdir()
        self.run_sessions(home)

    def test_runs_side_by_side_share_the_proxy_log(self):
        """The reported log damage: a folder already in use, with a log from before."""
        home = self.tmp / "home"
        Ledger(home).close()
        old = "airlock: refused GET: a line from an earlier session\n"
        (home / "serve.log").write_bytes(old.encode())
        self.run_sessions(home, before=old)

    def run_sessions(self, home, before="", n=4):
        (home / "config.json").write_text(json.dumps({"local_model": {"enabled": False}}), encoding="utf-8")
        ports = free_ports(n)
        # unbuffered is the hard case: Python then writes each piece of a print on its own
        env = dict(self.env, AIRLOCK_HOME=str(home), PYTHONUNBUFFERED="1")
        procs = [subprocess.Popen([sys.executable, "-m", "airlock", "run", "--port", str(port), "--",
                                   sys.executable, "-c", _ASK], cwd=self.tmp, env=env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for port in ports]
        errs = [p.communicate(timeout=180)[1] for p in procs]
        self.assertEqual([p.returncode for p in procs], [0] * n, "\n".join(errs))

        log = (home / "serve.log").read_text(encoding="utf-8")
        self.assertTrue(log.startswith(before), "earlier lines are kept")
        kinds = Counter()
        for line in log[len(before):].splitlines():
            if re.fullmatch(r"airlock: no session needs the proxy on port \d+ any more; stopped", line):
                continue  # each proxy says so within a second of its session's end, so maybe not yet
            m = re.fullmatch(r"airlock: (?:listening on http://127\.0\.0\.1:(\d+) -> \S+"
                             r"|(local model) OFF .* private values loaded|(refused GET): .+)", line)
            self.assertIsNotNone(m, f"a damaged line in serve.log: {line!r}")
            kinds[m.group(1) or m.group(2) or m.group(3)] += 1
        self.assertEqual(kinds, {**{str(p): 1 for p in ports}, "local model": n, "refused GET": 60 * n})


class KeyFile(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="airlock-key-"))

    def key(self):
        led = Ledger(self.home)
        led.close()
        return led.key

    def test_a_half_written_key_is_waited_for_not_used(self):
        # an airlock from before this fix, or a disk without links, writes the file in place
        whole = os.urandom(32)
        (self.home / "key").write_bytes(whole[:7])
        t = threading.Timer(0.3, (self.home / "key").write_bytes, (whole,))
        t.start()
        try:
            self.assertEqual(self.key(), whole)
        finally:
            t.join()

    def test_a_damaged_key_or_token_stops_airlock_and_is_left_alone(self):
        for name, read in (("key", self.key), ("token", lambda: config.proxy_token(self.home))):
            for damaged in (b"", b"cut off"):
                (self.home / name).write_bytes(damaged)
                with mock.patch.object(osutil.time, "sleep"), self.assertRaises(SystemExit) as stop:
                    read()
                self.assertIn("is damaged", str(stop.exception))
                self.assertEqual((self.home / name).read_bytes(), damaged)

    def test_doctor_reports_a_damaged_key_or_token(self):
        def doctor():
            r = subprocess.run([sys.executable, "-m", "airlock", "doctor", "--port", str(free_ports(1)[0]), "--json"],
                               cwd=self.home, env=dict(os.environ, PYTHONPATH=str(ROOT), AIRLOCK_HOME=str(self.home)),
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
            checks = json.loads(r.stdout)["checks"]
            return [c["message"] for c in checks if c["status"] == "fail" and "is damaged" in c["message"]]
        self.assertEqual(doctor(), [])
        self.assertFalse((self.home / "key").exists() or (self.home / "token").exists(), "doctor makes neither")
        self.key(), config.proxy_token(self.home)
        self.assertEqual(doctor(), [])
        for name in ("key", "token"):
            (self.home / name).write_bytes(b"cut off")
        self.assertEqual([m.split(" is damaged")[0] for m in doctor()],
                         [str(self.home / "key"), str(self.home / "token")])

    def test_an_existing_key_and_token_are_kept(self):
        key, token = self.key(), config.proxy_token(self.home)
        osutil._create_whole(self.home / "key", b"n" * 32)
        osutil._create_whole(self.home / "token", b"n" * 64)
        self.assertEqual((self.key(), config.proxy_token(self.home)), (key, token))
        self.assertEqual({p.name for p in self.home.iterdir()}, {"key", "token", "ledger.db"})

    @unittest.skipIf(os.name == "nt", "Windows renames instead of linking")
    def test_a_disk_without_links(self):
        with mock.patch.object(osutil.os, "link", side_effect=PermissionError(1, "Operation not permitted")):
            key = self.key()
            self.assertEqual((len(key), self.key()), (32, key))
        self.assertEqual((self.home / "key").stat().st_mode & 0o777, 0o600)


class SharedLogs(Together):
    def test_a_log_that_cannot_be_opened_says_which_and_why(self):
        with self.assertRaises(OSError) as e:  # a folder is in the way
            osutil.open_append(self.tmp)
        self.assertEqual(str(e.exception.filename), str(self.tmp))
        self.assertNotIn(str(self.tmp), e.exception.strerror)

    def test_audit_lines_from_several_proxies_all_arrive(self):
        home = self.tmp / "home"
        home.mkdir()
        self.together(_AUDIT, home, 6)
        lines = (home / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        entries = [json.loads(x) for x in lines]
        self.assertEqual(Counter(e["who"] for e in entries), {str(i): 300 for i in range(6)})


if __name__ == "__main__":
    unittest.main(verbosity=2)
