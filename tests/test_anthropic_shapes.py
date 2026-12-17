"""Answers in the shapes the Anthropic API really sends, from its documentation.

The fixtures in tests/fixtures/anthropic are Anthropic's published example streams and
messages, unchanged (see SOURCES.md there). Where a test needs a placeholder in an answer,
it edits a copy in memory and the test names the strings it changes.

Checks that put-back keeps every documented event working: text, tool calls, thinking with
its signature, server tools, ping and error events, and lines that aren't valid JSON. The
last tests send the same bytes through the real proxy over HTTP.

  python3 tests/test_anthropic_shapes.py
"""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock import config  # noqa: E402
from airlock.engine import Engine, SSERewriter  # noqa: E402
from airlock.proxy import _Server, make_handler  # noqa: E402

FIX = ROOT / "tests" / "fixtures" / "anthropic"
TERM = "Northwind Health"


def fixture(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def engine() -> Engine:
    tmp = Path(tempfile.mkdtemp(prefix="airlock-shapes-"))
    (tmp / "config.json").write_text(json.dumps({
        "default_identity": "work", "desktop_notifications": False, "local_model": {"enabled": False},
        "identities": {"work": {"denylist": [TERM]}, "personal": {}}}))
    return Engine(config.load(str(tmp / "config.json")), tmp / "home", None, log=lambda m: None)


def ask(e: Engine, text: str = f"what's the weather at {TERM}?"):
    body = {"model": "m", "max_tokens": 10, "stream": True,
            "messages": [{"role": "user", "content": text}]}
    ctx = e.filter_request(body, {"x-claude-code-session-id": "shapes"})
    ph = ctx.vault.by_value[TERM]
    return ctx, ph


def rewrite(e: Engine, vault, stream: str) -> str:
    """Feed a stream through SSERewriter one line at a time, as the proxy does."""
    sse, out = SSERewriter(e, vault), b""
    lines = stream.split("\n")
    for line in lines[:-1] if stream.endswith("\n") else lines:  # what readline() gives, newline cut off
        out += sse.feed_line(line.rstrip("\r"))
    out += sse.finish()
    return out.decode("utf-8")


def events(stream: str) -> list[tuple[str | None, str]]:
    """(event name, data) for each event; data is the raw text after `data:`."""
    out = []
    for block in stream.split("\n\n"):
        lines = [x for x in block.split("\n") if x]
        if not lines:
            continue
        name = next((x[6:].strip() for x in lines if x.startswith("event:")), None)
        data = "\n".join(x[5:].lstrip() for x in lines if x.startswith("data:"))
        out.append((name, data if data else "\n".join(lines)))
    return out


def accumulate(stream: str) -> dict:
    """What an SDK's accumulator builds from a stream: one entry per content block index."""
    blocks: dict[int, dict] = {}
    for _, data in events(stream):
        try:
            d = json.loads(data)
        except json.JSONDecodeError:
            continue
        if d.get("type") == "content_block_start":
            blocks[d["index"]] = dict(d["content_block"], _json="")
        elif d.get("type") == "content_block_delta":
            b, delta = blocks[d["index"]], d["delta"]
            kind = delta["type"]
            if kind == "text_delta":
                b["text"] += delta["text"]
            elif kind == "input_json_delta":
                b["_json"] += delta["partial_json"]
            elif kind == "thinking_delta":
                b["thinking"] += delta["thinking"]
            elif kind == "signature_delta":
                b["signature"] += delta["signature"]
    for b in blocks.values():
        if b.get("type") in ("tool_use", "server_tool_use") and b["_json"]:
            b["input"] = json.loads(b["_json"])
        b.pop("_json")
    return blocks


def well_formed(test: unittest.TestCase, stream: str) -> None:
    """Every event ends with a blank line, and a named event's JSON says the same type."""
    test.assertTrue(stream.endswith("\n\n"), stream[-40:])
    for name, data in events(stream):
        try:
            d = json.loads(data)
        except json.JSONDecodeError:
            continue
        if name is not None and isinstance(d, dict):
            test.assertEqual(name, d.get("type"), data)


def without_empty_deltas(evs):
    """Deltas that add nothing (the docs' first `"partial_json": ""`). The proxy may drop them."""
    return [(n, d) for n, d in evs
            if not (n == "content_block_delta" and json.loads(d)["delta"].get("partial_json") == "")]


def same_events(test: unittest.TestCase, got: str, want: str) -> None:
    g, w = without_empty_deltas(events(got)), without_empty_deltas(events(want))
    test.assertEqual([n for n, _ in g], [n for n, _ in w])
    for (_, a), (_, b) in zip(g, w):
        try:
            test.assertEqual(json.loads(a), json.loads(b))
        except json.JSONDecodeError:
            test.assertEqual(a, b)  # not JSON: passed on as it came


class DocumentedStreamsPassThrough(unittest.TestCase):
    """With nothing to put back, every documented stream comes out as it went in."""

    def check(self, name):
        e = engine()
        ctx, _ = ask(e)
        src = fixture(name)
        out = rewrite(e, ctx.vault, src)
        well_formed(self, out)
        same_events(self, out, src)
        self.assertEqual(accumulate(out), accumulate(src))

    def test_basic_text(self):
        self.check("stream_basic_text.sse")

    def test_tool_use(self):
        self.check("stream_tool_use.sse")

    def test_thinking(self):
        self.check("stream_thinking.sse")

    def test_web_search_with_the_docs_own_elisions(self):
        e = engine()
        ctx, _ = ask(e)
        src = fixture("stream_web_search.sse")
        out = rewrite(e, ctx.vault, src)
        same_events(self, out, src)
        # the docs' shortened lines aren't JSON: they go on byte for byte, not dropped
        for line in src.split("\n"):
            if line.endswith("...]}}") or line == "...":
                self.assertIn(line, out.split("\n"))

    def test_error_event(self):
        e = engine()
        ctx, _ = ask(e)
        src = fixture("stream_error_event.sse")
        self.assertEqual(rewrite(e, ctx.vault, src), src)


class PlaceholdersInDocumentedStreams(unittest.TestCase):
    """The documented streams with a placeholder written into them, split the way the API splits text."""

    def test_text_split_across_deltas(self):
        # stream_tool_use.sse: the text deltas " San" and " Francisco" carry the placeholder instead
        e = engine()
        ctx, ph = ask(e)
        src = (fixture("stream_tool_use.sse")
               .replace('"text":" San"', f'"text":" {ph[:4]}"')
               .replace('"text":" Francisco"', f'"text":"{ph[4:]}"'))
        out = rewrite(e, ctx.vault, src)
        well_formed(self, out)
        blocks = accumulate(out)
        self.assertEqual(blocks[0]["text"], f"Okay, let's check the weather for {TERM}, CA:")
        self.assertNotIn("[[", blocks[0]["text"])

    def test_tool_input_keeps_placeholders_for_tools_not_on_the_list(self):
        # stream_tool_use.sse: partial_json " \"San", " Francisc", "o," carry the placeholder instead.
        # get_weather isn't in rehydrate_tools, so its input keeps the placeholder.
        e = engine()
        ctx, ph = ask(e)
        src = (fixture("stream_tool_use.sse")
               .replace('"partial_json":" \\"San"', f'"partial_json":" \\"{ph[:3]}"')
               .replace('"partial_json":" Francisc"', f'"partial_json":"{ph[3:-2]}"')
               .replace('"partial_json":"o,"', f'"partial_json":"{ph[-2:]},"'))
        blocks = accumulate(rewrite(e, ctx.vault, src))
        self.assertEqual(blocks[1]["input"], {"location": f"{ph}, CA"})

    def test_tool_input_gets_real_values_for_tools_on_the_list(self):
        # as above, with the documented tool renamed from get_weather to Read (on the default list)
        e = engine()
        ctx, ph = ask(e)
        src = (fixture("stream_tool_use.sse")
               .replace('"name":"get_weather"', '"name":"Read"')
               .replace('"partial_json":" \\"San"', f'"partial_json":" \\"{ph[:3]}"')
               .replace('"partial_json":" Francisc"', f'"partial_json":"{ph[3:-2]}"')
               .replace('"partial_json":"o,"', f'"partial_json":"{ph[-2:]},"'))
        blocks = accumulate(rewrite(e, ctx.vault, src))
        self.assertEqual(blocks[1]["input"], {"location": f"{TERM}, CA"})

    def test_thinking_and_its_signature_are_never_changed(self):
        # stream_thinking.sse: "Euclidean algorithm" in the first thinking delta and "**21**" in the
        # text block carry the placeholder. Thinking is signed and goes back to the API as it came,
        # so a real value put into it would leave the machine on the next turn.
        e = engine()
        ctx, ph = ask(e)
        src = (fixture("stream_thinking.sse")
               .replace("Euclidean algorithm", ph)
               .replace("**21**", f"**21** at {ph}"))
        out = rewrite(e, ctx.vault, src)
        blocks, orig = accumulate(out), accumulate(src)
        self.assertIn(ph, blocks[0]["thinking"])
        self.assertNotIn(TERM, blocks[0]["thinking"])
        self.assertEqual(blocks[0]["signature"], orig[0]["signature"])
        self.assertTrue(blocks[1]["text"].endswith(f"**21** at {TERM}."))

    def test_server_tool_input_is_left_alone(self):
        # stream_web_search.sse: " NY" and "C to" in the web_search query carry the placeholder
        # instead. The search already ran on Anthropic's side with the placeholder.
        e = engine()
        ctx, ph = ask(e)
        src = (fixture("stream_web_search.sse")
               .replace('"partial_json":" NY"', f'"partial_json":" {ph[:5]}"')
               .replace('"partial_json":"C to"', f'"partial_json":"{ph[5:]} to"'))
        out = rewrite(e, ctx.vault, src)
        self.assertEqual(accumulate(out)[1]["input"], {"query": f"weather {ph} today"})

    def test_error_event_mid_text_passes_through(self):
        # stream_basic_text.sse cut after its first text delta, followed by the documented error event
        e = engine()
        ctx, _ = ask(e)
        basic = fixture("stream_basic_text.sse")
        cut = basic[:basic.index("event: content_block_delta", basic.index('"Hello"'))]
        out = rewrite(e, ctx.vault, cut + fixture("stream_error_event.sse"))
        self.assertEqual(events(out)[-1], ("error", json.dumps(
            {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}})))
        self.assertEqual(accumulate(out)[0]["text"], "Hello")


class DocumentedMessage(unittest.TestCase):
    def test_plain_message(self):
        # message_text.json with its "Hello!" changed to name the placeholder
        e = engine()
        ctx, ph = ask(e)
        msg = json.loads(fixture("message_text.json"))
        msg["content"][0]["text"] = f"Hello from {ph}!"
        out = e.rehydrate_message(msg, ctx.vault)
        self.assertEqual(out["content"][0]["text"], f"Hello from {TERM}!")
        self.assertEqual({k: v for k, v in out.items() if k != "content"},
                         {k: v for k, v in json.loads(fixture("message_text.json")).items() if k != "content"})


class _Replay(BaseHTTPRequestHandler):
    """Answers every Messages request with a documented fixture, chunked in small pieces.

    Puts the first placeholder it was sent where the test asks for one, so the answer
    names what the request really carried."""
    protocol_version = "HTTP/1.1"
    received: list = []
    stream = ""
    message = ""

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).received.append(raw)
        body = json.loads(raw)
        ph = next(iter(sorted(set(__import__("re").findall(r"\[\[[A-Z]+_\d+\]\]",
                                                             json.dumps(body["messages"]))))), "")
        if body.get("stream"):
            data, ctype = self.stream.replace("{PH}", ph).encode(), "text/event-stream; charset=utf-8"
        else:
            data, ctype = self.message.replace("{PH}", ph).encode(), "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for i in range(0, len(data), 13):  # 13 bytes: lines and multi-byte characters split mid-way
            piece = data[i:i + 13]
            self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")


class OverHttp(unittest.TestCase):
    """The proxy itself, between a client and an upstream that replays the documented bytes."""

    @classmethod
    def setUpClass(cls):
        cls.up = _Server(("127.0.0.1", 0), _Replay)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        cls.e = engine()
        cls.token = "t" * 32
        handler = make_handler(cls.e, f"http://127.0.0.1:{cls.up.server_port}", None, cls.token)
        cls.px = _Server(("127.0.0.1", 0), handler)
        threading.Thread(target=cls.px.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for s in (cls.px, cls.up):
            s.shutdown()
            s.server_close()

    def post(self, stream: bool):
        c = http.client.HTTPConnection("127.0.0.1", self.px.server_port, timeout=30)
        body = {"model": "m", "max_tokens": 10, "stream": stream,
                "messages": [{"role": "user", "content": f"weather at {TERM}?"}]}
        c.request("POST", "/v1/messages", json.dumps(body), {
            "Content-Type": "application/json", "x-airlock-token": self.token,
            "x-claude-code-session-id": f"http-{stream}"})
        r = c.getresponse()
        try:
            return r.status, r.getheader("Content-Type"), r.read().decode("utf-8")
        finally:
            c.close()

    def test_stream(self):
        # stream_thinking.sse with "**21**" in the text block followed by the placeholder;
        # its thinking deltas hold "×", a multi-byte character the 13-byte chunks split
        _Replay.stream = fixture("stream_thinking.sse").replace("**21**", "**21** near {PH}")
        status, ctype, out = self.post(True)
        self.assertEqual(status, 200)
        self.assertIn("text/event-stream", ctype)
        well_formed(self, out)
        blocks = accumulate(out)
        self.assertIn("1071 = 2 × 462 + 147", blocks[0]["thinking"])
        self.assertTrue(blocks[1]["text"].endswith(f"**21** near {TERM}."), blocks[1]["text"])
        self.assertNotIn(TERM.encode(), _Replay.received[-1])

    def test_message(self):
        # message_text.json with its "Hello!" changed to name the placeholder
        _Replay.message = fixture("message_text.json").replace('"Hello!"', '"Hello from {PH}!"')
        status, ctype, out = self.post(False)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(out)["content"][0]["text"], f"Hello from {TERM}!")
        self.assertNotIn(TERM.encode(), _Replay.received[-1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
