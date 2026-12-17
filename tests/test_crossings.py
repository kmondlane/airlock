"""What may appear in two identities without being flagged, and what still may not.

  python3 tests/test_crossings.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

NOTE = ("the quarterly review of the harbour project moved to thursday because the crane supplier asked for "
        "two more weeks and nobody wanted to explain that to the board before lunch again")
MAIL = "write to dana.w@client.example"


def numbered(text):
    """As the Read tool returns it."""
    return "\n".join(f"{i:6}\t{line}" for i, line in enumerate(text.splitlines(), 1))


class Base(unittest.TestCase):
    def setUp(self):
        self.home = Path(tempfile.mkdtemp(prefix="airlock-cross-"))
        gitconfig = self.home / "gitconfig"
        gitconfig.write_text("[user]\n\tname = Zelda Quimby\n\temail = zelda@quimby.example\n")
        self.env = dict(os.environ, AIRLOCK_HOME=str(self.home), PYTHONPATH=str(ROOT), PYTHONUTF8="1",
                        GIT_CONFIG_GLOBAL=str(gitconfig))
        old = os.environ.get("GIT_CONFIG_GLOBAL")
        os.environ["GIT_CONFIG_GLOBAL"] = str(gitconfig)
        self.addCleanup(lambda: os.environ.pop("GIT_CONFIG_GLOBAL") if old is None
                        else os.environ.update(GIT_CONFIG_GLOBAL=old))
        self.engine()

    def engine(self, **work):
        from airlock import config as cfgmod
        from airlock.engine import Engine
        (self.home / "config.json").write_text(json.dumps({
            "default_identity": "work", "identities": {"work": work, "personal": {}},
            "local_model": {"enabled": False}, "desktop_notifications": False}))
        self.logged = []
        self.e = Engine(cfgmod.load(str(self.home / "config.json")), self.home, None, log=self.logged.append)

    def send(self, identity, text):
        """Returns the reason it was blocked, or None."""
        body = {"tools": [{"name": "Read"}], "messages": [{"role": "user", "content": text}]}
        ctx = self.e.filter_request(body, {"x-airlock-identity": identity})
        blocked = self.e.raise_flags(self.e.check_cross(ctx), "test")
        if not blocked:
            self.e.commit(ctx, "test")
        return blocked

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "airlock", *args], cwd=self.home, env=self.env,
                              capture_output=True, text=True, encoding="utf-8", timeout=60)

    def allow(self, *args):
        p = self.cli("allow-crossing", *args)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def ids(self, reason):
        return re.search(r"airlock allow-crossing ([\w ]+?)(?: and|\.|$)", reason).group(1).split()


class NotACrossing(Base):
    def test_public_license_texts(self):
        files = sorted((ROOT / "airlock" / "common").glob("*.txt"))
        self.assertGreaterEqual(len(files), 5)
        for f in files:
            text = f.read_text(encoding="utf-8")
            for form in (text, numbered(text), "\n".join(f" * {x}" for x in text.splitlines())):
                with self.subTest(f=f.name, form=form[:12]):
                    self.assertIsNone(self.send("work", "Copyright (c) 2024 Acme Widgets\n" + form))
                    self.assertIsNone(self.send("personal", "Copyright (c) 2025 Someone\n" + form))

    def test_your_own_git_log(self):
        def log(n):
            return "\n".join(f"commit {i:040x}\nAuthor: Zelda Quimby <zelda@quimby.example>\n"
                             f"Date:   Mon Dec {i} 10:00:0{i} 2026 -0500\n\n    Change {i}\n\n"
                             "    Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>\n" for i in range(n, n + 4))
        self.assertIsNone(self.send("work", log(1)))
        self.assertIsNone(self.send("personal", log(5)))

    def test_claude_is_not_a_private_name(self):
        from airlock import detect
        for name in ("Claude", "Claude Fable 5.2", "Claude Opus 4.1 (1M context)"):
            line = f"Co-Authored-By: {name} <noreply@anthropic.com>"
            self.assertEqual(detect.rule_spans(line), [], line)
        self.assertTrue(detect.rule_spans("Co-Authored-By: Claude Monet <claude@monet.example>"))


class StillACrossing(Base):
    def test_a_secret_crossing_shows_none_of_the_secret(self):
        key = "sk-ant-api03-" + "Zq8RtW2" * 8
        self.assertIsNone(self.send("work", f"deploy with {key}"))
        reason = self.send("personal", f"try {key} here")
        self.assertIsNotNone(reason, "a key seen in work and then in personal is a crossing")
        shown = reason + "\n".join(self.logged) + json.dumps(self.e.ledger.events(), default=str)
        for piece in (key[:2] + "...", key[:6], key[-6:]):
            self.assertNotIn(piece, shown)

    def test_details_and_passages(self):
        for text in (MAIL, NOTE, "Author: Dana Wu <dana.w@client.example>"):
            self.engine()
            self.assertIsNone(self.send("work", text))
            self.assertIsNotNone(self.send("personal", text), text)

    def test_a_passage_next_to_a_license(self):
        mit = (ROOT / "airlock/common/MIT.txt").read_text(encoding="utf-8")
        self.send("work", NOTE + "\n" + mit)
        self.assertIsNotNone(self.send("personal", mit + "\n" + NOTE))

    def test_your_git_address_when_an_identity_owns_it(self):
        self.engine(accounts=["zelda@quimby.example"])
        self.assertIsNotNone(self.send("personal", "mail zelda@quimby.example"))

    def test_line_numbers_do_not_hide_a_passage(self):
        lines = NOTE.replace(" of ", " of\n").replace(" for ", " for\n").replace(" and ", " and\n")
        self.send("work", numbered(lines))
        self.assertIsNotNone(self.send("personal", NOTE))


class Allow(Base):
    def test_the_message_says_how_to_allow_it(self):
        for text in (MAIL, NOTE, MAIL + "\n" + NOTE):
            with self.subTest(text=text[:20]):
                self.setUp()
                self.send("work", text)
                self.allow(*self.ids(self.send("personal", text)))
                self.assertIsNone(self.send("personal", text), "the running proxy must notice")

    def test_only_what_was_allowed(self):
        self.send("work", MAIL + " or eve@client.example\n" + NOTE)
        self.allow(*self.ids(self.send("personal", MAIL)))
        self.assertIsNone(self.send("personal", MAIL))
        self.assertIsNotNone(self.send("personal", "eve@client.example"))
        self.assertIsNotNone(self.send("personal", NOTE))

    def test_an_allowed_value_is_still_masked(self):
        self.allow("dana.w@client.example")
        body = {"messages": [{"role": "user", "content": MAIL}]}
        self.e.filter_request(body, {"x-airlock-identity": "work"})
        self.assertNotIn("dana", json.dumps(body))

    def test_by_text_and_by_file_before_it_happens(self):
        f = self.home / "policy.md"
        f.write_text(NOTE)
        self.allow("Dana.W@client.example")
        self.allow("--file", str(f))
        self.send("work", MAIL + "\n" + NOTE)
        self.assertIsNone(self.send("personal", MAIL + "\n" + NOTE))

    def test_list_and_remove(self):
        self.send("work", MAIL + "\n" + NOTE)
        ids = self.ids(self.send("personal", MAIL + "\n" + NOTE))
        self.assertEqual(len(ids), 2)
        self.allow(*ids)
        listed = self.allow("--list")
        for i in ids:
            self.assertIn(i, listed)
        self.assertNotIn("dana", listed)
        self.allow("--remove", *ids)
        self.assertIsNotNone(self.send("personal", MAIL))
        self.assertIsNotNone(self.send("personal", NOTE))

    def test_unknown_ids_are_refused(self):
        for args in (["0123456789"], ["p0123456789"], ["--remove", "0123456789"], []):
            p = self.cli("allow-crossing", *args)
            self.assertNotEqual(p.returncode, 0, args)
            self.assertNotIn("Traceback", p.stderr)

    def test_a_denylisted_term_cannot_be_allowed(self):
        self.engine(denylist=["Harbourgate"])
        reason = self.send("personal", "Harbourgate called")
        self.assertIsNotNone(reason)
        self.assertNotIn("airlock allow-crossing", reason)
        for arg in ("Harbourgate", self.e.ledger.fp("Harbourgate")[:10]):
            p = self.cli("allow-crossing", arg)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("work", p.stderr)

    def test_nothing_readable_is_stored(self):
        self.send("work", MAIL + "\n" + NOTE)
        self.allow(*self.ids(self.send("personal", MAIL + "\n" + NOTE)))
        self.allow("eve@client.example")
        for f in self.home.glob("ledger.db*"):
            for word in (b"dana.w", b"eve@", b"harbour"):
                self.assertNotIn(word, f.read_bytes())


if __name__ == "__main__":
    unittest.main(verbosity=2)
