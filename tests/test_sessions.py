"""Each Claude Code session has its own placeholders.

  python3 tests/test_sessions.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import config as cfgmod  # noqa: E402
from airlock.engine import Engine, SSERewriter  # noqa: E402

KEY_A, KEY_B = "sk-ant-" + "Q7x" * 10, "sk-ant-" + "W3z" * 10


def engine():
    home = Path(tempfile.mkdtemp(prefix="airlock-sess-"))
    (home / "c.json").write_text(json.dumps({
        "default_identity": "personal", "local_model": {"enabled": False}, "desktop_notifications": False,
        "identities": {"work": {"paths": [str(home / "work")]}, "personal": {}}}))
    e = Engine(cfgmod.load(str(home / "c.json")), home, None, log=lambda m: None)
    e.work_dir = str(home / "work")
    return e


def ask(e, *messages, session="s1", identity="work", system=None, metadata=None):
    """Filter a conversation. Strings are user messages. Returns (what is sent, ctx)."""
    body = {"tools": [{"name": "Read"}], "messages": [
        m if isinstance(m, dict) else {"role": "user", "content": m} for m in messages]}
    if system:
        body["system"] = system
    if metadata:
        body["metadata"] = metadata
    headers = {}
    if session:
        headers["x-claude-code-session-id"] = session
    if identity:
        headers["x-airlock-identity"] = identity
    ctx = e.filter_request(body, headers)
    return json.dumps(body["messages"]), ctx


def shown(e, ctx, text):
    return e.rehydrate_message({"content": [{"type": "text", "text": text}]}, ctx.vault)["content"][0]["text"]


def written(e, ctx, text):
    msg = {"content": [{"type": "tool_use", "name": "Write", "input": {"file_path": "a", "content": text}}]}
    return e.rehydrate_message(msg, ctx.vault)["content"][0]["input"]


class Separate(unittest.TestCase):
    def test_one_session_cannot_show_another_sessions_value(self):
        for other in ({"session": "s2"}, {"identity": "personal"}, {"session": None}):
            with self.subTest(other=other):
                e = engine()
                _, a = ask(e, f"key {KEY_A} mail zelda@quimby.example")
                _, b = ask(e, "hello", **other)
                text = "[[KEY_1]] [[EMAIL_1]]"
                self.assertIn(KEY_A, shown(e, a, text))
                self.assertEqual(shown(e, b, text), text)

    def test_streams_use_their_own_session(self):
        e = engine()
        _, a = ask(e, f"key {KEY_A}")
        _, b = ask(e, f"key {KEY_B}", session="s2")
        for ctx, want, other in ((a, KEY_A, KEY_B), (b, KEY_B, KEY_A)):
            sse, out = SSERewriter(e, ctx.vault), b""
            for ev in ({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                       {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "[[KEY"}},
                       {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "_1]]"}},
                       {"type": "content_block_stop", "index": 0}):
                sse.feed_line("data: " + json.dumps(ev))
                out += sse.feed_line("")
            self.assertIn(want, out.decode())
            self.assertNotIn(other, out.decode())

    def test_numbers_do_not_tell_about_other_sessions(self):
        e = engine()
        ask(e, " ".join(f"u{i}@quimby.example" for i in range(20)))
        self.assertIn("[[EMAIL_1]]", ask(e, "zelda@quimby.example", session="s2")[0])

    def test_same_session_keeps_its_placeholders(self):
        e = engine()
        first, _ = ask(e, f"key {KEY_A}")
        again, ctx = ask(e, f"key {KEY_A}", f"and {KEY_B}")
        self.assertIn("[[KEY_1]]", first)
        self.assertIn("[[KEY_1]]", again)
        self.assertIn("[[KEY_2]]", again)
        self.assertEqual(shown(e, ctx, "[[KEY_2]] [[KEY_1]]"), f"{KEY_B} {KEY_A}")

    def test_a_value_found_once_is_masked_in_every_session(self):
        # the local model may miss a name the second time: separating must not lose that
        e = engine()
        ask(e, "Author: Zelda Quimby <zelda@quimby.example>")
        out, _ = ask(e, "lunch with Zelda Quimby", session="s2")
        self.assertNotIn("Zelda", out)

    def test_session_from_the_metadata(self):
        e = engine()
        meta = {"user_id": json.dumps({"device_id": "d", "session_id": "m1"})}
        _, a = ask(e, f"key {KEY_A}", session=None, metadata=meta)
        _, b = ask(e, "hello", session="m1")
        self.assertIs(a.vault, b.vault)
        for odd in ({"user_id": "plain"}, {"user_id": None}, {"user_id": "[1]"}, {"user_id": '{"session_id": [1]}'}):
            ask(e, "hello", session=None, metadata=odd)


class ForeignPlaceholders(unittest.TestCase):
    """A fork or a restarted proxy brings placeholders this session never handed out."""

    def old_reply(self):
        return {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "I must keep [[KEY_1]]", "signature": "x"},
            {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": "echo [[EMAIL_1]]"}}]}

    def test_an_old_number_never_gets_a_new_value(self):
        e = engine()
        out, ctx = ask(e, "hi", self.old_reply(), f"key {KEY_B} mail zelda@quimby.example")
        self.assertEqual(shown(e, ctx, "[[KEY_1]] [[EMAIL_1]]"), "[[KEY_1]] [[EMAIL_1]]")
        self.assertIn("key [[KEY_2]] mail [[EMAIL_2]]", out)

    def test_an_old_placeholder_is_not_written_to_a_file(self):
        e = engine()
        _, ctx = ask(e, "hi", self.old_reply(), "go on")
        self.assertIn("airlock_refused", written(e, ctx, "k=[[KEY_1]]"))

    def test_a_file_that_really_contains_a_placeholder_can_be_edited(self):
        e = engine()
        doc = "airlock writes [[KEY_1]] instead"
        _, ctx = ask(e, doc, {"role": "assistant", "content": doc}, f"now {KEY_B}")
        self.assertEqual(written(e, ctx, doc)["content"], doc)


class IdentityOfASession(unittest.TestCase):
    def test_a_side_call_without_a_folder_keeps_the_identity(self):
        # titles and summaries don't say which folder they are for: as "personal" they were blocked
        e = engine()
        _, a = ask(e, "mail zelda@quimby.example", identity=None, system=f"Primary working directory: {e.work_dir}")
        self.assertEqual(a.identity, "work")
        e.check_cross(a, record=True)
        _, b = ask(e, "title for: mail zelda@quimby.example", identity=None)
        self.assertEqual(b.identity, "work")
        self.assertEqual(e.check_cross(b), [])
        self.assertEqual(ask(e, "hi", identity=None, session="s2")[1].identity, "personal")


if __name__ == "__main__":
    unittest.main(verbosity=2)
