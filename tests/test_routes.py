"""Whether anything takes Claude Code past airlock. Real `airlock run`, a stand-in for Claude Code, on any OS.

  python3 tests/test_routes.py

Covers each setting that real Claude Code (2.1.358) was seen to follow past the proxy: `run` refuses to start,
what it starts is pinned to the proxy, and it says so when a session ends without a single request.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock import admin, routes, runs  # noqa: E402

WIN = os.name == "nt"
OTHER = "http://gateway.example/v1"
# what stands in for Claude Code: tells the test how it was started, and asks the API something if told to
_CLAUDE = """
import http.client, json, os, pathlib, sys
from urllib.parse import urlparse
pathlib.Path(os.environ["SEEN"]).write_text(json.dumps({"args": sys.argv[1:], "env": dict(os.environ)}))
if os.environ.get("ASK"):
    u = urlparse(os.environ["ANTHROPIC_BASE_URL"])
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=20)
    h = dict(l.split(": ", 1) for l in os.environ["ANTHROPIC_CUSTOM_HEADERS"].splitlines())
    c.request("POST", "/v1/messages", json.dumps({"model": "m", "messages": [{"role": "user", "content": "hi"}]}), h)
    c.getresponse().read()
"""


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(t.cleanup)
        self.tmp = Path(t.name).resolve()
        self.home, self.project, self.managed = self.tmp / "home", self.tmp / "project", self.tmp / "managed"
        for d in (self.home, self.project, self.managed, self.tmp / "bin"):
            d.mkdir()
        self.port = 8787

    def settings(self, path, **env):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"env": env}), encoding="utf-8")

    def here(self, policies=()):
        """Only this test's settings count, not those of the computer it runs on."""
        for p in (mock.patch.object(routes, "managed_folder", lambda: self.managed),
                  mock.patch.object(routes, "_policies", lambda: list(policies)),
                  mock.patch.object(Path, "home", classmethod(lambda c: self.home))):
            p.start()
            self.addCleanup(p.stop)

    def find(self, env=None, given=None, pinned=True):
        self.here()
        return routes.find(env or {}, str(self.project), self.port, given, pinned)


class WhatIsFound(Case):
    def places(self):
        return {"user": self.home / ".claude" / "settings.json", "global": self.home / ".claude.json",
                "old global": self.home / ".claude" / ".config.json",
                "project": self.project / ".claude" / "settings.json",
                "local": self.project / ".claude" / "settings.local.json",
                "managed": self.managed / "managed-settings.json",
                "managed drop-in": self.managed / "managed-settings.d" / "10-api.json"}

    def test_nothing(self):
        self.assertEqual(self.find({"ANTHROPIC_BASE_URL": OTHER, "CLAUDE_CODE_USE_BEDROCK": "0"}), [])

    def test_a_provider_switch_in_the_terminal(self):
        for name in routes.PROVIDERS:
            for on in ("1", "true"):
                with self.subTest(name, value=on):
                    [why] = self.find({name: on})
                    self.assertIn(f"{name} is set in this terminal", why)

    def test_a_provider_switch_or_an_address_in_any_settings_file(self):
        for where, path in self.places().items():
            for name, value in (("CLAUDE_CODE_USE_VERTEX", "1"), ("ANTHROPIC_BASE_URL", OTHER),
                                ("ANTHROPIC_UNIX_SOCKET", "/tmp/x.sock"), ("ANTHROPIC_CUSTOM_HEADERS", "x-team: a")):
                with self.subTest(where, name=name):
                    self.settings(path, **{name: value})
                    [why] = self.find()
                    self.assertIn(str(path), why)
                    self.assertIn(name, why)
                    self.assertNotIn(value, why.replace(str(path), "").replace(name, "") if len(value) > 1 else "")
                    path.unlink()

    def test_another_config_folder(self):
        self.settings(self.home / ".claude" / "settings.json", ANTHROPIC_BASE_URL=OTHER)  # not read then
        other = self.tmp / "cfg"
        self.assertEqual(self.find({"CLAUDE_CONFIG_DIR": str(other)}), [])
        self.settings(other / "settings.json", CLAUDE_CODE_USE_FOUNDRY="1")
        self.assertEqual(len(self.find({"CLAUDE_CONFIG_DIR": str(other)})), 1)

    def test_airlocks_own_address_is_fine(self):
        f = self.home / ".claude" / "settings.json"
        self.settings(f, ANTHROPIC_BASE_URL="http://127.0.0.1:8787", ANTHROPIC_CUSTOM_HEADERS="x-airlock-token: t")
        self.assertEqual(self.find(), [])
        for url in ("http://127.0.0.1:8788", "http://127.0.0.1.evil.example:8787", "https://127.0.0.1:8787", "http://["):
            self.settings(f, ANTHROPIC_BASE_URL=url)
            self.assertEqual(len(self.find()), 1, url)

    def test_a_managed_no_proxy_that_leaves_this_computer_out(self):
        f = self.managed / "managed-settings.json"
        self.settings(f, NO_PROXY="corp.example")
        self.assertEqual(self.find(), [])  # no web proxy, no problem
        self.assertEqual(len(self.find({"https_proxy": "http://proxy.example"})), 1)
        self.settings(f, NO_PROXY="corp.example,127.0.0.1", HTTPS_PROXY="http://proxy.example")
        self.assertEqual(self.find(), [])

    def test_files_that_are_no_settings(self):
        f = self.home / ".claude" / "settings.json"
        f.parent.mkdir()
        for text in ("", "{", "[]", '{"env": []}', '{"env": {"CLAUDE_CODE_USE_BEDROCK": null}}'):
            f.write_text(text)
            self.assertEqual(self.find(), [], text)

    def test_utf_16(self):  # what `>` writes in Windows PowerShell, and Claude Code reads
        for enc in ("utf-16", "utf-8-sig", "latin-1"):  # the last with a byte that isn't UTF-8
            f = self.managed / "managed-settings.json"
            f.write_bytes(json.dumps({"by": "é", "env": {"ANTHROPIC_BASE_URL": OTHER}}, ensure_ascii=False).encode(enc))
            self.assertEqual(len(self.find()), 1, enc)
            if enc == "utf-16":  # cut off in the middle of a letter
                f.write_bytes(f.read_bytes() + b"\n")
                self.assertEqual(len(self.find()), 1, "odd length")

    def test_a_policy_that_is_no_file(self):
        self.here([("the policy", {"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}})])
        [why] = routes.find({}, None, 8787)
        self.assertIn("the policy", why)

    def test_a_no_proxy_of_your_own_when_airlock_cant_pin(self):
        self.settings(self.home / ".claude" / "settings.json", no_proxy="corp.example", HTTPS_PROXY="http://proxy.example")
        self.assertEqual(self.find(), [])  # the pinned one wins
        self.assertEqual(len(self.find(pinned=False)), 1)

    def test_doctor_says_it(self):
        with mock.patch.object(routes, "find", lambda *a, pinned=True: ["it goes"] if pinned else ["it goes", "this too"]):
            self.assertEqual(admin.check_routes(8787), [
                (admin.FAIL, "it goes"), (admin.WARN, "if another program starts Claude Code: this too")])


class WhatIsClaudeCode(Case):
    def test_where_its_arguments_start(self):
        for cmd, at in ((["claude", "x"], 1), ([r"C:\bin\Claude.CMD"], 1), (["/opt/claude"], 1),
                        (["npx", "-y", "@anthropic-ai/claude-code@2.1.0", "-p"], 3), (["npx", "claude"], 2),
                        (["npx", "claude-tools"], None), (["bash", "-c", "claude"], None), (["claude-x"], None), ([], None)):
            self.assertEqual(routes.claude_args(cmd), at, cmd)

    def test_npx_is_pinned(self):
        self.here()
        cmd, _ = routes.pin(["npx", "-y", "@anthropic-ai/claude-code", "-p", "hi"], {}, str(self.project), 8787, self.home)
        self.assertEqual(cmd[:4] + cmd[5:], ["npx", "-y", "@anthropic-ai/claude-code", "--settings", "-p", "hi"])

    def pin(self, *cmd):
        self.here()
        return routes.pin(list(cmd), {}, str(self.project), 8787, self.home)[0]

    def test_a_subcommand_only_comes_first(self):
        # after --settings, Claude Code takes `logs` for a question and starts a session
        got = self.pin("claude", "--settings", "{}", "logs")
        self.assertEqual(got[1::2], ["--settings", "logs"])
        self.assertIn("ANTHROPIC_BASE_URL", Path(got[2]).read_text())
        for cmd in (["claude", "mcp", "get", "agents"], ["claude", "logs", "x"]):
            self.assertEqual(self.pin(*cmd), cmd)
        for cmd in (["--settings", "{}", "attach", "x"], ["--model", "opus", "attach", "x", "-p"], ["--settings={}", "agents"]):
            with self.assertRaises(routes.WentElsewhere, msg=cmd):
                self.pin("claude", *cmd)

    def test_settings_that_claude_code_would_drop(self):  # with airlock's part in them
        for bad in ('{"a": NaN}', '{"a": 1e999}', '{"permissions": "x"}', '{"env": "x"}', "[]", "~nosuchuser/x.json"):
            with self.assertRaises(routes.WentElsewhere, msg=bad):
                self.pin("claude", "--settings", bad)

    def test_your_own_env_names_stay_but_for_airlocks(self):
        cmd = self.pin("claude", "--settings", '{"env": {"myName": "1", "Disable_Bug_Command": "0"}}')
        env = json.loads(Path(cmd[2]).read_text())["env"]
        self.assertEqual((env["myName"], "Disable_Bug_Command" in env, env["DISABLE_BUG_COMMAND"]), ("1", False, "1"))

    def test_when_no_request_is_worth_a_word(self):
        self.here()
        for cmd, yes in ((["claude"], True), (["claude", "-p", "x"], True), (["bash", "-c", "cd x; claude -c"], True),
                         (["claude", "mcp", "list"], False), (["claude", "--version"], False), (["claude", "--bg", "x"], False),
                         (["bash", "claude-tools/a.sh"], False), (["python3", "x.py"], False)):
            self.assertEqual(routes.asks_something(cmd, {}, str(self.project)), yes, cmd)
        # set up by hand: requests come with these headers, which don't say which session they are from
        self.settings(self.home / ".claude" / "settings.json", ANTHROPIC_CUSTOM_HEADERS="x-airlock-token: t")
        self.assertFalse(routes.asks_something(["claude"], {}, str(self.project)))


class WhatIsStarted(Case):
    """Through the real command, with no proxy needed until the session is let through."""

    def run_airlock(self, *cmd, ask=False, **env):
        seen = self.tmp / "seen.json"
        seen.unlink(missing_ok=True)
        fake = self.tmp / "claude.py"
        fake.write_text(_CLAUDE, encoding="utf-8")
        if WIN:
            (self.tmp / "bin" / "claude.cmd").write_text(f'@"{sys.executable}" "{fake}" %*\r\n')
        else:
            sh = self.tmp / "bin" / "claude"
            sh.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n')
            sh.chmod(0o755)
        home = self.home / ".airlock"
        home.mkdir(exist_ok=True)
        (home / "config.json").write_text(json.dumps({"local_model": {"enabled": False}, "desktop_notifications": False}))
        clean = {k: v for k, v in os.environ.items()
                 if not k.upper().startswith(("ANTHROPIC_", "CLAUDE")) and "PROXY" not in k.upper()}
        r = subprocess.run(
            [sys.executable, str(ROOT / "airlock_start.py"), "run", "--port", str(free_port()), "--", *cmd],
            cwd=self.project, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
            env={**clean, "HOME": str(self.home), "USERPROFILE": str(self.home), "AIRLOCK_HOME": str(home),
                 "AIRLOCK_UPSTREAM": "http://127.0.0.1:9", "SEEN": str(seen), "ASK": "1" if ask else "",
                 "PATH": str(self.tmp / "bin") + os.pathsep + clean["PATH"], **env})
        self.err = r.stderr
        return json.loads(seen.read_text()) if seen.exists() else None

    def refused(self, *cmd, says, **env):
        self.assertIsNone(self.run_airlock(*cmd, **env), "it was started")
        self.assertIn(says, self.err)
        self.assertIn("Nothing was started", self.err)
        self.assertFalse((self.home / ".airlock" / "serve.log").exists(), "a proxy was started")

    def pinned(self, seen):
        self.assertEqual(seen["args"][0], "--settings", self.err)
        return json.loads(Path(seen["args"][1]).read_text())

    def test_refused(self):
        self.refused("claude", says="CLAUDE_CODE_USE_BEDROCK", CLAUDE_CODE_USE_BEDROCK="1")
        self.refused("bash", says="CLAUDE_CODE_USE_BEDROCK", CLAUDE_CODE_USE_BEDROCK="1")  # claude may come later
        self.refused("claude", "--cloud", "do this", says="Anthropic's computers")
        self.refused("claude", "--remote=do this", says="Anthropic's computers")
        self.refused("claude", "--desktop", says="desktop app")
        self.refused("claude", "--environment", "x", says="another computer")
        self.refused("claude", "attach", "abc", says="background service")
        self.refused("claude", "agents", says="background service")
        self.refused("claude", "--model", "opus", "agents", says="background service")
        self.refused("claude", "--settings", json.dumps({"env": {"ANTHROPIC_BASE_URL": OTHER}}) if not WIN else
                     self.own(ANTHROPIC_BASE_URL=OTHER), says="the --settings you gave")
        self.refused("claude", "--settings=nowhere.json", says="can't be read")
        self.settings(self.project / ".claude" / "settings.json", ANTHROPIC_BASE_URL=OTHER)
        self.refused("claude", says="AIRLOCK_UPSTREAM")

    def own(self, **env):
        f = self.tmp / "own settings.json"
        f.write_text(json.dumps({"model": "opus", "env": env}))
        return str(f)

    def test_a_question_that_looks_like_an_option_is_only_a_question(self):
        seen = self.run_airlock("claude", "-p", "--", "--cloud")
        self.assertEqual(seen["args"][2:], ["-p", "--", "--cloud"])

    def test_pinned_with_a_web_proxy_about(self):
        seen = self.run_airlock("claude", "-p", "hi there", HTTPS_PROXY="http://proxy.example:3128", NO_PROXY="corp.example")
        env = self.pinned(seen)["env"]
        self.assertEqual(seen["args"][2:], ["-p", "hi there"])
        self.assertEqual(env["ANTHROPIC_BASE_URL"], seen["env"]["ANTHROPIC_BASE_URL"])
        self.assertTrue(all(env[name] == "" for name in routes.PROVIDERS))
        self.assertEqual(env["ANTHROPIC_UNIX_SOCKET"], "")
        for name in ("DISABLE_FEEDBACK_COMMAND", "DISABLE_BUG_COMMAND", "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"):
            self.assertEqual((env[name], seen["env"][name]), ("1", "1"))
        for got in (env["NO_PROXY"], env["no_proxy"], seen["env"]["NO_PROXY"], *([] if WIN else [seen["env"]["no_proxy"]])):
            self.assertEqual(got, "corp.example,127.0.0.1,localhost")
        token = (self.home / ".airlock" / "token").read_text()
        self.assertNotIn(token, json.dumps([seen["args"], env]))
        if not WIN:
            self.assertEqual(Path(seen["args"][1]).stat().st_mode & 0o77, 0)

    def test_a_no_proxy_in_your_settings_file_stays(self):
        self.settings(self.home / ".claude" / "settings.json", NO_PROXY="from.the.file")
        env = self.pinned(self.run_airlock("claude"))["env"]
        self.assertEqual(env["NO_PROXY"], "from.the.file,127.0.0.1,localhost")

    def test_your_own_settings_stay(self):
        seen = self.run_airlock("claude", "--settings", "first.json", "--settings", self.own(MINE="1", NO_PROXY="*"), "-c")
        got = self.pinned(seen)
        self.assertEqual((got["model"], got["env"]["MINE"], got["env"]["NO_PROXY"]), ("opus", "1", "*"))
        self.assertEqual(seen["args"][2:], ["-c"])

    def test_subcommands_and_other_programs_are_left_alone(self):
        self.assertEqual(self.run_airlock("claude", "mcp", "list")["args"], ["mcp", "list"])
        self.assertNotIn("nothing from this session", self.err)
        other = self.run_airlock(sys.executable, str(self.tmp / "claude.py"), "x")
        self.assertEqual(other["args"], ["x"])
        self.assertIn("127.0.0.1", other["env"]["NO_PROXY"])
        self.assertIn("isn't Claude Code itself", self.err)

    def test_says_so_when_no_request_came(self):
        self.assertIsNotNone(self.run_airlock("claude", "-p", "hi"))
        self.assertIn("nothing from this session came through airlock", self.err)
        self.assertIsNotNone(self.run_airlock("claude", "-p", "hi", ask=True))
        self.assertNotIn("nothing from this session", self.err)
        self.assertIsNotNone(self.run_airlock("claude", "--version"))
        self.assertNotIn("nothing from this session", self.err)
        self.assertNotIn("isn't Claude Code itself", self.err)
        self.assertIsNone(self.run_airlock(str(self.tmp / "gone" / "claude")))
        self.assertIn("wasn't found", self.err)
        self.assertNotIn("nothing from this session", self.err)


class WhatTheProxyNotes(Case):
    def test_only_a_process_id(self):
        for bad in (None, "", "0", "../x", "12; rm", "1" * 12):
            runs.note_request(self.home, bad)
        self.assertFalse((self.home / "runs").exists())
        (self.home / "runs").mkdir()
        runs.note_request(self.home, "123")
        self.assertTrue(runs.saw_request(self.home, 123))
        runs.note_request(self.home, str(os.getpid()))
        with mock.patch.object(routes.osutil, "IS_WINDOWS", True):
            routes.watch(self.home)  # a new session doesn't take over the mark of an old one with its process id
        self.assertFalse(runs.saw_request(self.home, os.getpid()))
        runs.saw_request(self.home, 123, forget=True)
        self.assertFalse(runs.saw_request(self.home, 123))


if __name__ == "__main__":
    unittest.main(verbosity=1)
