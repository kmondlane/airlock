"""The local model lists too much: only the private part of what it lists is masked, and nothing private is let go.

  python3 tests/test_narrow.py

The model here is a stub that gives the answers written in each test. The two in ReportedCases are what
qwen2.5:3b listed in a real run on Dec 24, 2026. All names and values are made up.
"""
import random
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from airlock import detect, engine, narrow  # noqa: E402
from test_detection import StubModel, make_engine  # noqa: E402

INSTRUCTION = "Owner: followed by the name and email of the contact"


def run(text, *items, **raw):
    """(what is sent, {placeholder: value}) when the model lists `items`: (text, type)."""
    eng = make_engine(Path(tempfile.mkdtemp()), StubModel([{"text": t, "type": y} for t, y in items]), **raw)
    ctx = engine.Ctx(identity="work")
    out = eng.redact(text, ctx, use_llm=True)
    assert eng.rehydrate(out, ctx.vault) == text, "put-back must give the same text"
    return out, {ph: v for ph, (v, _) in ctx.vault.by_ph.items()}


def pieces(item, typ="PERSON"):
    return [item[a:b] for a, b in narrow.narrow(item, typ, detect._CONTACT, detect._STOP)]


class ReportedCases(unittest.TestCase):
    def test_an_instruction_is_not_a_person(self):
        text = f"Add a line to CONTACTS.md that says {INSTRUCTION} in notes.txt."
        for typ in ("PERSON", "ORG", "OTHER"):
            self.assertEqual(run(text, (INSTRUCTION, typ))[0], text, typ)

    def test_a_setting_keeps_its_name_and_hides_its_value(self):
        for typ in ("PERSON", "ORG", "OTHER"):
            out, values = run("DB_HOST=localhost\nDB_USER=kiosk_reader\n", ("DB_USER=kiosk_reader", typ))
            self.assertRegex(out, r"^DB_HOST=localhost\nDB_USER=\[\[[A-Z]+_1\]\]\n$")
            self.assertEqual(list(values.values()), ["kiosk_reader"])

    def test_what_claude_writes_with_the_placeholders_is_right(self):
        """The whole edit: the request goes out readable, the answer comes back with the real values."""
        contact = "Contact: Dana Whitfield, dana@harborlight.io"
        eng = make_engine(Path(tempfile.mkdtemp()), StubModel(
            [{"text": INSTRUCTION, "type": "PERSON"}, {"text": "DB_USER=kiosk_reader", "type": "OTHER"},
             {"text": contact, "type": "PERSON"}]))
        body = {"model": "x", "tools": [{"name": "Edit"}], "messages": [
            {"role": "user", "content": f"Add {INSTRUCTION}. Also add 'db user' and the DB_USER value."},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t",
                                          "content": f"{contact}\nDB_USER=kiosk_reader\n"}]}]}
        ctx = eng.filter_request(body, {})
        self.assertIn(INSTRUCTION, body["messages"][0]["content"])
        result = body["messages"][1]["content"][0]["content"]
        m = re.fullmatch(r"Contact: (\[\[PERSON_\d+\]\]), (\[\[EMAIL_\d+\]\])\nDB_USER=(\[\[OTHER_\d+\]\])\n", result)
        self.assertTrue(m, result)
        self.assertEqual(eng.rehydrate(f"Owner: {m[1]} {m[2]}\ndb user {m[3]}", ctx.vault),
                         "Owner: Dana Whitfield dana@harborlight.io\ndb user kiosk_reader")


class RealValuesInTheSamePlaces(unittest.TestCase):
    def test_a_name_inside_the_instruction(self):
        item = "Owner: followed by the name and email of Dana Whitfield"
        out, _ = run(f"Write {item}.", (item, "PERSON"))
        self.assertEqual(out, "Write Owner: followed by the name and email of [[PERSON_1]].")

    def test_after_a_label(self):
        for item, private in [
            ("Owner: Zelda Quimby", "Zelda Quimby"), ("Owner: zelda quimby", "zelda quimby"),
            ("**Owner:** Zelda Quimby", "Zelda Quimby"), ('"owner": "Zelda Quimby"', "Zelda Quimby"),
            ("Contact name: Will", "Will"), ("DB_USER=zquimby", "zquimby"), ("DB_USER=zelda_quimby", "zelda_quimby"),
            ("Client: Quimby & Sons, Inc", "Quimby & Sons, Inc"), ("Address: 12 Harbor Lane, Boston", "12 Harbor Lane, Boston"),
            ("invoice number: INV-20931", "INV-20931"), ("Owner: Zelda Quimby is the contact", "Zelda Quimby"),
        ]:
            for typ in ("PERSON", "ORG", "OTHER"):
                out, _ = run(f"x\n{item}\ny", (item, typ))
                self.assertNotIn(private, out, f"{item} as {typ}")
                self.assertIn("[[", out)

    def test_name_and_email_and_phone_get_their_own_placeholders(self):
        item = "Contact: Zelda Quimby, zq@harborlight.io, (555) 123-4567"
        out, values = run(item, (item, "PERSON"))
        self.assertEqual(out, "Contact: [[PERSON_1]], [[EMAIL_1]], [[PHONE_1]]")
        self.assertEqual(list(values.values()), ["Zelda Quimby", "zq@harborlight.io", "(555) 123-4567"])

    def test_a_setting_named_after_a_client_hides_the_name_too(self):
        out, _ = run("QUIMBY_DB_USER=reader9", ("QUIMBY_DB_USER=reader9", "OTHER"))
        self.assertEqual(out, "[[OTHER_1]]=[[OTHER_2]]")

    def test_a_secret_stays_a_secret(self):
        out, _ = run("DB_PASSWORD=tr0ub4dor-9x!", ("DB_PASSWORD=tr0ub4dor-9x!", "OTHER"))
        self.assertEqual(out, "DB_PASSWORD=[[SECRET_1]]")

    def test_names_made_of_ordinary_words(self):
        for item, typ in [("Bank of America", "ORG"), ("Department of the Interior", "ORG"), ("The Contact Company", "ORG"),
                          ("Line", "ORG"), ("Jean de la Cruz", "PERSON"), ("dana young", "PERSON"),
                          ("Johnson and Johnson", "ORG")]:
            self.assertEqual(pieces(item, typ), [item])
        self.assertEqual(pieces("Ask Will to sign the contract"), ["Ask Will"])
        self.assertEqual(pieces("Talk to dana about it"), ["Talk to dana about it"])
        self.assertEqual(pieces("Update the file for dana"), ["dana"])

    def test_a_name_that_is_an_ordinary_word_is_not_let_go(self):
        """The model says somebody is named here. When only ordinary words are left, one of them may be the name."""
        for item in ["Client: target", "Client: Target", "Client is target", "Owner: @target", "Target wants the contract",
                     "Owner: Key signs the contract", "Key and Quimby", "Do, Zelda Quimby", "Line: owner", "Owner: Field", "Codename: project light"]:
            self.assertEqual(pieces(item, "ORG"), [item])
            self.assertEqual(pieces(item, "PERSON"), [item])
        for typ in ("PERSON", "ORG", "OTHER"):
            self.assertEqual(pieces("DB_USER=app_user", typ), ["app_user"])
            self.assertEqual(pieces("Username: new_client", typ), ["new_client"])

    def test_half_a_name_is_not_let_go(self):
        for name in ("An Nguyen", "My Nguyen", "Do Nguyen", "Key Nguyen", "In Kim"):
            self.assertEqual(pieces(name), [name])
            self.assertEqual(pieces(f"Contact: {name}"), [name])
            self.assertEqual(pieces(f"{name} is the owner"), [name])
        self.assertEqual(pieces("Contact Field Smith"), ["Contact Field Smith"[8:]])

    def test_a_password_made_of_ordinary_words(self):
        for item in ("Password: invoice", "password=database", "the password is contact", "DB_PASSWORD=new_client",
                     "Owner: the password was follow the line"):
            for typ in ("PERSON", "ORG", "OTHER"):
                self.assertTrue(pieces(item, typ)[-1].endswith(re.split(r"[:=] ?| is | was ", item)[-1]), (item, typ))
        env = "DB_USER=kiosk_reader\nDB_PASSWORD=plain_word"  # listed as one: the names stay readable
        self.assertEqual(pieces(env, "OTHER"), ["kiosk_reader", "plain_word"])

    def test_one_line_that_must_be_masked_whole_leaves_the_others_readable(self):
        env = "DB_HOST=localhost\nDB_USER=kiosk_reader\nDB_NAME=database"
        for typ in ("PERSON", "ORG", "OTHER"):
            self.assertEqual(pieces(env, typ), ["kiosk_reader", "DB_NAME=database"])
        self.assertEqual(pieces("Zelda Quimby\ntarget\n4471", "ORG"), ["Zelda Quimby\ntarget\n4471"])

    def test_an_ordinary_word_is_not_masked_everywhere(self):
        """A masked piece is masked in every session, and under another identity it is a crossing."""
        for word in ("Button", "GitHub", "Monday", "Save Button"):
            item = f"Fix the {word} for Zelda"
            for p in pieces(item):
                self.assertNotEqual(p, word)
        self.assertEqual(pieces("Meet Zelda Quimby on Monday"), ["Meet Zelda Quimby"])
        self.assertEqual(pieces("Owner: Friday"), ["Owner: Friday"])
        item = "Fix the Button for Zelda Quimby on Monday"
        eng = make_engine(Path(tempfile.mkdtemp()), StubModel([{"text": item, "type": "PERSON"}]))
        def ask(identity, text):
            body = {"tools": [{"name": "Read"}], "messages": [{"role": "user", "content": text}]}
            hits = eng.check_cross(eng.filter_request(body, {"x-airlock-identity": identity}), record=True)
            return body["messages"][0]["content"], hits
        self.assertNotIn("Zelda", ask("work", item)[0])
        eng.lm = None
        self.assertEqual(ask("personal", "Make the Button blue by Monday"), ("Make the Button blue by Monday", []))

    def test_confidential_sentences_stay_whole(self):
        for item in ["We are closing the office", "We will replace the whole support team next month"]:
            for typ in ("PERSON", "ORG", "OTHER"):  # a small model gets the type wrong
                self.assertEqual(pieces(item, typ), [item])
        for item in ["we are closing the Boston office", "we are closing the office", "the client is unhappy with us",
                     "account number 4471-220", "the project is over budget"]:
            self.assertEqual(pieces(item, "OTHER"), [item])

    def test_when_in_doubt_the_whole_item_is_masked(self):
        for item in ["Owner: Jo",               # too short to mask wherever it occurs
                     "PORT=8080", "DB_USER=admin",  # stands in a hundred other places
                     "speak to harborlight about it",  # an unknown word in lower case
                     "Owner: [[PERSON_4]]"]:
            self.assertEqual(pieces(item), [item])

    def test_the_value_is_also_masked_where_it_stands_alone(self):
        item = "Owner: Quimby"
        out, _ = run(f"{item}\nAsk Quimby, or see QuimbyController and quimbyish Quimbyish.", (item, "PERSON"))
        self.assertEqual(out, "Owner: [[PERSON_1]]\nAsk [[PERSON_1]], or see [[PERSON_1]]Controller and quimbyish Quimbyish.")

    def test_an_item_that_ends_inside_a_word(self):
        """Long lines are cut into chunks, so the model can see half a name."""
        out, _ = run("Owner: Quimbyson", ("Owner: Quimby", "PERSON"))
        self.assertEqual(out, "Owner: [[PERSON_1]]son")


class OnlyListedWordsAreShown(unittest.TestCase):
    PRIVATE = ["Zelda Quimby", "zelda quimby", "Quimby", "Harborlight Labs", "harborlight", "zq@harborlight.io",
               "zelda_quimby", "INV-20931", "12 Orchard Way", "+1 555 123 4567", "Ana", "O'Quimby", "Łukasz Żak",
               "张伟", "7734412", "QUIMBY"]
    AROUND = ["Owner:", "owner", "Contact", "followed by", "the name and email of", "DB_USER=", "is the contact", "and",
              "Name:", "email", ",", "(", ")", "-", "\n", "for the", "please add", "who will sign", "to", "Client:",
              "is late with", "said", "'", "|", "The", "Write"]

    def test_random_items(self):
        rnd = random.Random(20261224)
        cut = 0
        for _ in range(20_000):
            parts = [rnd.choice(self.AROUND) for _ in range(rnd.randint(0, 5))]
            values = rnd.sample(self.PRIVATE, rnd.randint(1, 2))
            for v in values:
                parts.insert(rnd.randint(0, len(parts)), v)
            item = " ".join(parts).replace("= ", "=").strip()
            for typ in ("PERSON", "ORG", "ADDRESS", "OTHER"):
                spans = narrow.narrow(item, typ, detect._CONTACT, detect._STOP)
                shown = list(item)
                for a, b in spans:
                    shown[a:b] = " " * (b - a)
                left = "".join(shown)
                cut += bool(left.strip())
                for w in re.findall(r"[^\W_]+(?:['’][^\W_]+)*", left):
                    self.assertTrue(narrow._tight(w) or narrow._common(w) or w == "will", (item, typ, w))
                for v in values:
                    self.assertNotRegex(left, rf"(?<!\w){re.escape(v)}(?!\w)", (item, typ))
        self.assertGreater(cut, 20_000)  # it does cut, it isn't only "mask it all"

    def test_the_word_lists_hold_no_names(self):
        self.assertFalse((narrow.FIELD | narrow._FUNCTION) & narrow._GIVEN)
        common = narrow._words("common_words.txt")
        self.assertFalse(common & (narrow._GIVEN | narrow._ALSO_NAMES))
        self.assertTrue(all(w.isascii() and w.islower() and w.isalpha() for w in common))


class Scan(unittest.TestCase):
    def test_plain_finds_are_masked_as_before(self):
        spans, _ = StubModel([{"text": "Quimby", "type": "PERSON"}]).scan("Quimby, Quimbys and QuimbyController")
        self.assertEqual([(s.start, s.value) for s in spans], [(0, "Quimby"), (8, "Quimby"), (20, "Quimby")])


if __name__ == "__main__":
    unittest.main(verbosity=1)
