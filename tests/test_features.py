"""Allow list, custom rules and monitor mode. Offline, any OS. All names are made up.

  python3 tests/test_features.py
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import http.client
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from airlock import config as cfgmod, engine  # noqa: E402
from test_product import Base, free_port  # noqa: E402


_ENGINES = []


def make(tmp: Path, raw: dict) -> engine.Engine:
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "config.json").write_text(json.dumps(raw))
    cfg = cfgmod.load(str(tmp / "config.json"))
    eng = engine.Engine(cfg, tmp, None, log=lambda m: None)
    _ENGINES.append(eng)
    return eng


def tearDownModule():
    for eng in _ENGINES:
        eng.ledger.close()


def masked(eng, text, identity="personal"):
    return eng.redact(text, engine.Ctx(identity=identity))


class AllowList(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_allowed_name_is_left_alone_but_others_are_masked(self):
        text = "Thanks Priya Raman and Tomasz Nowak for the review."
        before = masked(make(self.tmp / "a", {}), text)
        self.assertNotIn("Priya Raman", before)
        after = masked(make(self.tmp / "b", {"allow": ["priya raman"]}), text)
        self.assertIn("Priya Raman", after)
        self.assertNotIn("Tomasz Nowak", after)

    def test_allow_never_unmasks_secrets_or_your_own_denylist(self):
        key = "sk-ant-api03-" + "Zq7" * 20
        eng = make(self.tmp, {"allow": [key, "Project Bluefin"],
                              "identities": {"work": {"denylist": ["Project Bluefin"]}}})
        out = masked(eng, f"key={key} for Project Bluefin")
        self.assertNotIn(key, out)
        self.assertNotIn("Project Bluefin", out)

    def test_allow_command_and_live_reload(self):
        cfg = self.tmp / "config.json"
        eng = make(self.tmp, {})
        env = dict(os.environ, PYTHONPATH=str(ROOT), AIRLOCK_HOME=str(self.tmp / "home"))
        run = lambda *a: subprocess.run([sys.executable, "-m", "airlock", "--config", str(cfg), "allow", *a],  # noqa: E731
                                        env=env, capture_output=True, text=True)
        self.assertIn("added 1", run("Priya Raman").stdout)
        self.assertIn("added 0", run("PRIYA RAMAN").stdout)
        self.assertEqual(run("--list").stdout.strip(), "Priya Raman")
        time.sleep(0.05)
        os.utime(cfg, (time.time() + 5, time.time() + 5))  # coarse mtimes on some filesystems
        eng.filter_request({"messages": [{"role": "user", "content": "hi"}]}, {})
        self.assertIn("Priya Raman", masked(eng, "ask Priya Raman"))
        self.assertIn("removed 1", run("--remove", "priya raman").stdout)
        self.assertEqual(json.loads(cfg.read_text())["allow"], [])

    def test_broken_config_edit_keeps_previous_lists(self):
        eng = make(self.tmp, {"allow": ["Priya Raman"]})
        (self.tmp / "config.json").write_text("{not json")
        os.utime(self.tmp / "config.json", (time.time() + 5, time.time() + 5))
        eng.reload_if_changed()
        self.assertIn("Priya Raman", masked(eng, "ask Priya Raman"))


class CustomRules(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.work = self.tmp / "work"
        self.work.mkdir()

    def test_pattern_is_masked_with_its_own_type(self):
        eng = make(self.tmp, {"custom_rules": [
            {"name": "ticket", "pattern": "ACME-[0-9]{2,6}", "type": "TICKET"},
            {"name": "host", "pattern": r"[a-z0-9-]+\.corp\.acme\.example", "type": "HOST"}]})
        out = masked(eng, "see ACME-4821 on build-07.corp.acme.example")
        self.assertNotIn("ACME-4821", out)
        self.assertNotIn("build-07.corp.acme.example", out)
        self.assertIn("[[TICKET_", out)
        self.assertIn("[[HOST_", out)

    def test_owned_pattern_is_flagged_in_the_other_identity(self):
        eng = make(self.tmp, {"on_cross_identity": "block",
                              "identities": {"work": {"paths": [str(self.work)]}},
                              "custom_rules": [{"name": "ticket", "pattern": "ACME-[0-9]+",
                                                "type": "TICKET", "identity": "work"}]})
        body = {"messages": [{"role": "user", "content": "remind me about ACME-4821 tonight"}]}
        ctx = eng.filter_request(body, {"x-airlock-identity": "personal"})
        hits = eng.check_cross(ctx)
        self.assertTrue(any(h["from"] == "work" and h["to"] == "personal" for h in hits), hits)
        self.assertNotIn("ACME-4821", json.dumps(body))

    def test_an_owned_value_is_flagged_every_time(self):
        # once masked, a value is also a known one, without an owner: that must not hide whose it is
        for text in ("remind me about ACME-4821", "ask NORTHWIND health", "\u0130\u0130 Northwind Health",
                     "mail Me@Northwind-Health.example"):
            eng = make(self.tmp, {"on_cross_identity": "block", "identities": {"work": {
                "denylist": ["Northwind Health"], "accounts": ["me@northwind-health.example"]}},
                "custom_rules": [{"name": "ticket", "pattern": "ACME-[0-9]+", "type": "TICKET", "identity": "work"}]})
            for session in ("a", "a", "b"):
                body = {"messages": [{"role": "user", "content": text}]}
                ctx = eng.filter_request(body, {"x-airlock-identity": "personal", "x-claude-code-session-id": session})
                with self.subTest(text=text, session=session):
                    self.assertIsNotNone(eng.raise_flags(eng.check_cross(ctx), "t"))
                    for part in ("4821", "northwind", "health"):
                        self.assertNotIn(part, json.dumps(body["messages"]).lower())

    def test_bad_rules_are_refused_with_the_reason(self):
        for rule, words in [({"pattern": "ACME-[0-9"}, "bad pattern"),
                            ({"pattern": "x", "type": "ticket"}, "capital letters"),
                            ({"pattern": "x", "identity": "home"}, "isn't one of"),
                            ({"name": "empty"}, "needs a")]:
            (self.tmp / "config.json").write_text(json.dumps({"custom_rules": [rule]}))
            with self.assertRaises(SystemExit) as e:
                cfgmod.load(str(self.tmp / "config.json"))
            self.assertIn(words, str(e.exception))


class Monitor(Base):
    def test_requests_go_out_unchanged_and_the_audit_says_what_would_happen(self):
        home = Path(self.env["AIRLOCK_HOME"])
        home.mkdir(parents=True)
        (home / "config.json").write_text(json.dumps({
            "local_model": {"enabled": False},
            "identities": {"work": {"denylist": ["Northwind Health"]}}}))
        up, pp = free_port(), free_port()
        log = self.tmp / "received.jsonl"
        self.start(str(ROOT / "tools/mock_upstream.py"), str(up), str(log), "text", port=up)
        self.start("-m", "airlock", "serve", "--monitor", "--port", str(pp),
                   "--upstream", f"http://127.0.0.1:{up}", port=pp)
        text = "Email dana.okafor@fastmail.example about the Northwind Health renewal"
        req = json.dumps({"model": "m", "max_tokens": 10, "stream": False,
                          "messages": [{"role": "user", "content": text}]})
        c = http.client.HTTPConnection("127.0.0.1", pp, timeout=20)
        c.request("POST", "/v1/messages", body=req,
                  headers={"Content-Type": "application/json", "x-airlock-identity": "personal",
                           "x-airlock-token": (home / "token").read_text()})
        r = c.getresponse()
        r.read()
        self.assertEqual(r.status, 200)
        c.request("HEAD", "/api/hello")  # Claude Code's startup check: not a request to report
        self.assertEqual(c.getresponse().read(), b"")
        c.close()
        sent = log.read_text().strip().splitlines()[-1]
        self.assertIn("dana.okafor@fastmail.example", sent)
        self.assertIn("Northwind Health", sent)
        entry = json.loads((home / "audit.jsonl").read_text().strip().splitlines()[-1])
        self.assertEqual(entry["mode"], "monitor")
        self.assertIsNone(entry["blocked"])
        self.assertIn("work", entry["would_block"])
        self.assertGreaterEqual(entry["redacted"].get("EMAIL", 0), 1)
        report = self.airlock("report").stdout
        self.assertIn("1 (1 sent, 0 blocked)", report)
        self.assertIn("monitor mode: 1 sent unchanged, 1 would have been blocked", report)
        # a request that monitor mode refuses is blocked, not also "sent unchanged"
        c = http.client.HTTPConnection("127.0.0.1", pp, timeout=20)
        c.request("POST", "/v1/messages", body=req)  # no token
        self.assertEqual(c.getresponse().status, 403)
        c.close()
        report = self.airlock("report").stdout
        self.assertIn("2 (1 sent, 1 blocked)", report)
        self.assertIn("monitor mode: 1 sent unchanged, 1 would have been blocked", report)
        doctor = self.airlock("doctor", "--port", str(pp)).stdout
        self.assertIn("MONITOR mode", doctor)


if __name__ == "__main__":
    unittest.main(verbosity=1)
