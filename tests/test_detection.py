"""Detection and audit fixes from the first real Ollama run, checked offline on any OS.

  python3 tests/test_detection.py

Covers: a local model that answers "unsure" on plain text no longer blocks it (unless
on_model_unsure is "block"); the audit log says whether the model really checked the text;
second-person names in notes are masked by the rules alone; AI model names in commit
trailers are left alone. All names here are made up.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import config as cfgmod, detect, engine  # noqa: E402


class StubModel(detect.LocalModel):
    """Answers like a local model would, without a server."""

    def __init__(self, items=(), unsure=False, fail=False):
        super().__init__("http://127.0.0.1:9/v1/chat/completions", "stub")
        self.items, self.unsure, self.fail = list(items), unsure, fail

    def _ask(self, chunk):
        if self.fail:
            raise detect.LocalModelError("local model failed: stub is down")
        return detect.clean_model_items(self.items, chunk), self.unsure


def make_engine(tmp: Path, model, **raw):
    cfg = cfgmod.load(str(tmp / "no-such-config.json"))
    cfg.raw.update(raw)
    return engine.Engine(cfg, tmp, model, log=lambda m: None)


def persons(text):
    return [s.value for s in detect.rule_spans(text) if s.type == "PERSON"]


class UnsureModel(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_unsure_on_plain_text_is_allowed_and_recorded(self):
        eng = make_engine(self.tmp, StubModel(unsure=True))
        ctx = engine.Ctx(identity="work")
        out = eng.redact("How do I reverse a list in Python?", ctx, use_llm=True)
        self.assertEqual(out, "How do I reverse a list in Python?")
        self.assertEqual(ctx.llm_status, "unsure")
        eng.audit(ctx, "/v1/messages", None)
        entry = json.loads((self.tmp / "audit.jsonl").read_text().splitlines()[-1])
        self.assertFalse(entry["local_model"])
        self.assertEqual(entry["local_model_status"], "unsure")

    def test_unsure_can_still_block_when_configured(self):
        eng = make_engine(self.tmp, StubModel(unsure=True), on_model_unsure="block")
        with self.assertRaises(engine.Blocked) as cm:
            eng.redact("How do I reverse a list in Python?", engine.Ctx(identity="work"), use_llm=True)
        self.assertIn("unsure", cm.exception.reason)

    def test_sure_model_is_recorded_as_checked(self):
        eng = make_engine(self.tmp, StubModel())
        ctx = engine.Ctx(identity="work")
        eng.redact("Plain question.", ctx, use_llm=True)
        eng.audit(ctx, "/v1/messages", None)
        entry = json.loads((self.tmp / "audit.jsonl").read_text().splitlines()[-1])
        self.assertTrue(entry["local_model"])
        self.assertEqual(entry["local_model_status"], "ok")

    def test_model_down_is_blocked_and_audited(self):
        eng = make_engine(self.tmp, StubModel(fail=True))
        body = {"model": "x", "messages": [{"role": "user", "content": "hello"}]}
        with self.assertRaises(engine.Blocked) as cm:
            eng.filter_request(body, {})
        b = cm.exception
        self.assertIsNotNone(b.ctx)
        self.assertEqual(b.ctx.llm_status, "failed")
        eng.audit(b.ctx, "/v1/messages", b.reason)
        entry = json.loads((self.tmp / "audit.jsonl").read_text().splitlines()[-1])
        self.assertIn("local model", entry["blocked"])
        self.assertFalse(entry["local_model"])
        self.assertEqual(entry["local_model_status"], "failed")


class Names(unittest.TestCase):
    def test_second_person_in_a_note_is_masked_by_rules(self):
        self.assertEqual(persons("Call with Tomasz Brennan moved to Thursday."), ["Tomasz Brennan"])

    def test_name_shapes(self):
        for name in ["Jan van Dijk", "Ben O'Neil", "Priya R. Shah", "Leo De Luca", "Maria Del Rio",
                     "Ana DeSouza", "Kate Olsen-Price"]:
            self.assertEqual(persons(f"Notes from {name} today."), [name], name)

    def test_words_after_a_given_name_that_are_not_surnames(self):
        for text in ["Jan Feb Mar totals", "Mark As Read", "Max Retries", "Jack Street", "Ben Code"]:
            self.assertEqual(persons(text), [], text)

    def test_scan_without_model_masks_the_name(self):
        with tempfile.TemporaryDirectory() as d:
            note = Path(d) / "note.txt"
            note.write_text("Lunch with Tomasz Brennan about the roadmap.\n", encoding="utf-8")
            env = {**__import__("os").environ, "AIRLOCK_HOME": str(Path(d) / "home"), "PYTHONPATH": str(ROOT)}
            out = subprocess.run([sys.executable, "-m", "airlock", "scan", "--no-llm", str(note)],
                                 cwd=d, env=env, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertNotIn("Tomasz Brennan", out.stdout)
            self.assertIn("[[PERSON_1]]", out.stdout)


class ModelNames(unittest.TestCase):
    TRAILER = "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"

    def test_rules_leave_ai_names_alone(self):
        self.assertEqual(persons(self.TRAILER), [])
        self.assertEqual(persons("Ask Claude Code or GPT Turbo"), [])

    def test_model_output_drops_ai_names(self):
        items = [{"text": "Claude Opus", "type": "PERSON"}, {"text": "Tomasz Brennan", "type": "PERSON"}]
        kept = detect.clean_model_items(items, self.TRAILER + "\nReviewed by Tomasz Brennan")
        self.assertEqual(kept, [("Tomasz Brennan", "PERSON")])

    def test_trailer_survives_a_full_redact(self):
        eng = make_engine(Path(tempfile.mkdtemp()), StubModel(items=[{"text": "Claude Opus", "type": "PERSON"}]))
        text = "Fix retry loop\n\n" + self.TRAILER
        self.assertEqual(eng.redact(text, engine.Ctx(identity="work"), use_llm=True), text)


if __name__ == "__main__":
    unittest.main(verbosity=1)
