"""Detection and audit fixes from the first real Ollama run, checked offline on any OS.

  python3 tests/test_detection.py

Covers: a local model that answers "unsure" on plain text no longer blocks it (unless
on_model_unsure is "block"); the audit log says whether the model really checked the text;
second-person names in notes are masked by the rules alone; keys of many services are masked; AI model names in commit
trailers are left alone. All names here are made up.
"""
import json
import random
import string
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from airlock import config as cfgmod, detect, engine, keys  # noqa: E402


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
                     "Ana DeSouza", "Kate Olsen-Price", "Dana Whitfield", "Ada Lovelace", "Linus Brandt"]:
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


class KeyFormats(unittest.TestCase):
    """The patterns from Gitleaks. Every key here is random and made while the test runs."""

    def setUp(self):
        self.rnd = random.Random(8301)

    def some(self, n, letters=string.ascii_letters + string.digits):
        return "".join(self.rnd.choice(letters) for _ in range(n))

    def masked(self, text):
        for s in reversed(detect.resolve(detect.rule_spans(text))):
            text = text[:s.start] + "[[" + s.type + "_1]]" + text[s.end:]
        return text

    def test_keys_with_a_mark_of_their_own(self):
        low, hexa, up = string.ascii_lowercase + string.digits, "0123456789abcdef", string.ascii_uppercase + string.digits
        some = self.some
        marks = {
            "dp.pt.": some(43), "dt0c01.": some(24, up) + "." + some(64, up), "glsa_": some(32) + "_" + some(8, hexa),
            "PMAK-": some(24, hexa) + "-" + some(34, hexa), "pul-": some(40, hexa), "hvs.": some(95), "pplx-": some(48),
            "rubygems_": some(48, hexa), "shippo_live_": some(40, hexa), "xkeysib-": some(64, hexa) + "-" + some(16),
            "sntryu_": some(64, hexa), "AKCp": some(69), "CLOJARS_": some(60, low), "LTAI": some(20), "sha256~": some(43)}
        for mark, rest in marks.items():
            key = mark + rest
            for text in (f"it says {key} there", f'  "value": "{key}",', f"[{key}]", f"use {key}, then go on",
                         f'\\"{key}\\"', key, f"{key}\n"):
                with self.subTest(text=text):
                    sent = self.masked(text)
                    self.assertNotIn(rest[:12], sent)
                    self.assertNotIn(rest[-12:], sent)

    def test_keys_known_by_the_name_beside_them(self):
        low = string.ascii_lowercase + string.digits
        named = {"DATADOG_APP": self.some(40, low), "cloudflare": self.some(40, low), "netlify": self.some(43),
                 "heroku_id": "-".join(self.some(n, "0123456789abcdef") for n in (8, 4, 4, 4, 12))}
        for name, key in named.items():
            for text in (f'{name} = "{key}"', f"{name}: {key}\n", f'"{name}": "{key}"'):
                with self.subTest(text=text):
                    self.assertNotIn(key, self.masked(text))
            self.assertIn(key, self.masked(f"the file is {key}"), "without the name it can be anything")

    def test_stand_ins_are_not_keys(self):
        for text in ("heroku = 00000000-0000-1000-8000-000000000000", "datadog: " + "x" * 40,
                     'cloudflare = "[[TOKEN_1]]"', "netlify = " + "0" * 43):
            self.assertEqual([s for s in detect.rule_spans(text) if s.type in ("KEY", "TOKEN")], [], text)

    def test_git_commits_are_not_keys(self):
        names = "\n".join(k for rule in keys.RULES for k in rule.keywords)
        commits = [self.some(40, "0123456789abcdef") for _ in range(50)]
        text = names + "\n" + "\n".join(f"commit {c}\n    {c[:7]} and {c}: a change" for c in commits)
        sent = self.masked(text)
        self.assertEqual([c for c in commits if sent.count(c) != 2], [])

    def test_go_syntax_becomes_python_syntax(self):
        for go, py in {
                r"\b(p8e-(?i)[a-z]{3})x": r"\b(p8e-(?i:[a-z]{3}))x", r"(?i)a|b": r"(?i:a)|(?i:b)",
                r"x(a(?i)b|c)d|e": r"x(a(?i:b)|(?i:c))d|e", r"[[:alnum:]_]+\z": r"[0-9A-Za-z_]+\Z",
                r"[^][|$]$": r"[^]\[|$]\Z", r"\$(?i:q(?-i:R))": r"\$(?i:q(?-i:R))"}.items():
            self.assertEqual(keys.to_python(go), py, go)

    def test_every_pattern_works_and_says_where_it_is_from(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error", FutureWarning)
            warnings.simplefilter("error", DeprecationWarning)
            for rule in keys.RULES:
                rule.pattern, rule._allow, rule.keywords[0]
        data = Path(detect.__file__).parent / "data"
        self.assertRegex(json.loads((data / "gitleaks_rules.json").read_text(encoding="utf-8"))["version"], r"^v\d+\.")
        self.assertIn("MIT License", (data / "gitleaks_LICENSE.txt").read_text(encoding="utf-8"))

    def test_long_text_made_of_their_own_words_is_fast(self):
        words = " ".join(k + end for rule in keys.RULES for k in rule.keywords for end in ("", "=", "a1b2" * 9))
        text = (words * (300_000 // len(words) + 1))[:300_000]
        t0 = time.perf_counter()
        detect.rule_spans(text)
        self.assertLess(time.perf_counter() - t0, 20)

    def test_python_library_has_no_keys(self):
        found = {}
        names = {rule.id for rule in keys.RULES}
        for f in sorted(Path(json.__file__).parent.parent.glob("*.py")):
            spans = [s.value for s in detect.rule_spans(f.read_text(encoding="utf-8", errors="replace"))
                     if s.source in names]
            if spans:
                found[f.name] = spans
        self.assertEqual(found, {})


class IdentityFromRequest(unittest.TestCase):
    """Current Claude Code sends the working folder in a <system-reminder> inside an
    early user message, not in the system prompt. Found on a real Windows run."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        work = self.tmp / "work-repo"
        work.mkdir()
        (self.tmp / "config.json").write_text(json.dumps({"default_identity": "personal",
            "identities": {"work": {"paths": [str(work)]}, "personal": {"paths": []}}}))
        cfg = cfgmod.load(str(self.tmp / "config.json"))
        self.eng = engine.Engine(cfg, self.tmp, None, log=lambda m: None)
        self.work = work

    def body(self, messages, system="You are Claude Code, Anthropic's official CLI for Claude."):
        return {"model": "claude", "system": [{"type": "text", "text": system}], "messages": messages}

    def test_cwd_in_second_message_is_found(self):
        reminder = ("<system-reminder>\n# Environment\n - Primary working directory: "
                    f"{self.work}\n - Platform: win32\n</system-reminder>")
        body = self.body([
            {"role": "user", "content": [{"type": "text", "text": "<system-reminder>skills list</system-reminder>"}]},
            {"role": "user", "content": [{"type": "text", "text": reminder},
                                         {"type": "text", "text": "summarise customers.csv"}]},
        ])
        self.assertEqual(self.eng.identity_for({}, body), "work")

    def test_cwd_in_system_prompt_still_works(self):
        body = self.body([{"role": "user", "content": "hi"}],
                         system=f"Working directory: {self.work}\nPlatform: linux")
        self.assertEqual(self.eng.identity_for({}, body), "work")

    def test_no_cwd_uses_default(self):
        body = self.body([{"role": "user", "content": "hi"}])
        self.assertEqual(self.eng.identity_for({}, body), "personal")

    def test_header_wins(self):
        body = self.body([{"role": "user", "content": f"Working directory: {self.work}"}])
        self.assertEqual(self.eng.identity_for({"x-airlock-identity": "personal"}, body), "personal")


if __name__ == "__main__":
    unittest.main(verbosity=1)
