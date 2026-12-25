"""The masking path stays fast on big requests, and the fast overlap check picks what the plain one did.

Claude Code sends the whole conversation every turn, so a long session means requests of
hundreds of kilobytes with thousands of values to mask.

  python3 tests/test_performance.py
"""
import json
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from airlock import config, detect  # noqa: E402
from airlock.detect import Span  # noqa: E402
from airlock.engine import Engine  # noqa: E402


def plain_resolve(spans):
    """The check resolve() replaced: every span against every kept one."""
    rank = lambda s: (0 if s.type in detect.SECRET_TYPES else 1, -s.length, s.start)  # noqa: E731
    chosen, taken = [], []
    for s in sorted(spans, key=rank):
        if any(s.start < e and b < s.end for b, e in taken):
            continue
        chosen.append(s)
        taken.append((s.start, s.end))
    return sorted(chosen, key=lambda s: s.start)


class Resolve(unittest.TestCase):
    def test_same_choice_as_the_plain_check(self):
        rnd = random.Random(7)
        types = ["EMAIL", "PERSON", "SECRET", "PHONE", "KEY"]
        for _ in range(2000):
            spans = []
            for _ in range(rnd.randint(0, 25)):
                a = rnd.randint(0, 60)
                b = a + rnd.choice([0, 1, 2, 3, 5, 8, 13])  # empty spans too
                spans.append(Span(a, b, rnd.choice(types), "v", "test"))
            self.assertEqual(detect.resolve(spans), plain_resolve(spans), spans)

    def test_scales_to_a_big_request(self):
        # 40,000 spans, half inside the other half: the plain check took about 15 seconds here
        spans = [Span(i * 10, i * 10 + 8, "EMAIL", "v", "t") for i in range(20000)]
        spans += [Span(i * 10 + 2, i * 10 + 5, "PERSON", "v", "t") for i in range(20000)]
        t0 = time.perf_counter()
        kept = detect.resolve(spans)
        took = time.perf_counter() - t0
        self.assertEqual(len(kept), 20000)
        self.assertTrue(all(s.type == "EMAIL" for s in kept))
        self.assertLess(took, 2.0, f"resolve took {took:.2f}s")

    def test_secrets_win_then_longer_then_earlier(self):
        got = detect.resolve([Span(0, 10, "PERSON", "a", "t"), Span(5, 8, "SECRET", "b", "t"),
                              Span(8, 20, "EMAIL", "c", "t"), Span(9, 21, "EMAIL", "d", "t")])
        self.assertEqual([(s.start, s.end) for s in got], [(5, 8), (8, 20)])


class Widen(unittest.TestCase):
    def test_every_find_is_covered_and_nothing_else(self):
        rnd = random.Random(11)
        text = "".join(chr(97 + i % 26) for i in range(80))
        for _ in range(2000):
            spans = []
            for _ in range(rnd.randint(0, 12)):
                a = rnd.randint(0, 60)
                b = a + rnd.choice([1, 2, 3, 5, 8, 13])
                spans.append(Span(a, b, rnd.choice(["EMAIL", "PERSON", "SECRET"]), text[a:b], "test", rnd.choice([None, None, "work"])))
            got = detect.widen(detect.resolve(spans), spans, text)
            self.assertEqual({i for s in got for i in range(s.start, s.end)}, {i for s in spans for i in range(s.start, s.end)})
            for x, y in zip(got, got[1:]):
                self.assertLessEqual(x.end, y.start)
            for g in got:
                inside = [s for s in spans if g.start <= s.start and s.end <= g.end]
                self.assertEqual(g.value, text[g.start:g.end])
                self.assertEqual(g.type == "SECRET", any(s.type == "SECRET" for s in inside))
                self.assertEqual(g.owner, next((s.owner for s in inside if s.owner), None))

    def test_scales_to_a_big_request(self):
        text = "x" * 200010
        spans = [Span(i * 10, i * 10 + 8, "EMAIL", "v", "t") for i in range(20000)]
        spans += [Span(i * 10 + 5, i * 10 + 9, "PERSON", "v", "t") for i in range(20000)]
        t0 = time.perf_counter()
        self.assertEqual(len(detect.widen(detect.resolve(spans), spans, text)), 20000)
        self.assertLess(time.perf_counter() - t0, 2.0)


class BigRequest(unittest.TestCase):
    def test_a_long_session_turn(self):
        """~470 KB of made-up CRM rows with about 3,000 emails, invoices and phone numbers, sent twice.

        The rows are synthetic test text, not real data. Here one turn took 2.5 seconds before
        resolve() was rewritten and 1.1 after; the limit only catches a return to much slower."""
        tmp = Path(tempfile.mkdtemp(prefix="airlock-perf-"))
        (tmp / "c.json").write_text(json.dumps({
            "default_identity": "work", "desktop_notifications": False, "local_model": {"enabled": False},
            "identities": {"work": {}, "personal": {}}}))
        e = Engine(config.load(str(tmp / "c.json")), tmp / "home", None, log=lambda m: None)
        rnd = random.Random(1)
        first = ["Dana", "Marcus", "Priya", "Owen", "Lena", "Tomas", "Aiko", "Ravi", "Sofia", "Jonah"]
        last = ["Whitfield", "Oyelaran", "Okafor", "Lindqvist", "Moreau", "Haddad", "Kowalski", "Brennan"]
        rows = []
        for i in range(3000):
            f, l = rnd.choice(first), rnd.choice(last)
            rows.append(f"row {i}: {f} {l} <{f.lower()}.{l.lower()}{i}@client{i % 50}.example> called about "
                        f"invoice INV-{100000 + i}, phone (617) 555-{1000 + i % 9000:04d}. "
                        f"def handler_{i}(x): return x * {i}")
        text = "\n".join(rows)

        def body():
            return {"model": "m", "max_tokens": 1, "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
                    "messages": [{"role": "user", "content": [{"type": "text", "text": "look at this"}]},
                                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a",
                                                               "content": text}]}]}
        e.filter_request(body(), {"x-claude-code-session-id": "perf"})
        t0 = time.perf_counter()
        sent = body()
        ctx = e.filter_request(sent, {"x-claude-code-session-id": "perf"})
        took = time.perf_counter() - t0
        self.assertGreater(len(ctx.findings), 3000)
        self.assertNotIn("@client", json.dumps(sent))
        print(f"one turn: {took:.2f}s", file=sys.stderr)
        self.assertLess(took, 10.0, f"one turn took {took:.2f}s")


if __name__ == "__main__":
    unittest.main(verbosity=2)
