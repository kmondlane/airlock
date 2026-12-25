"""Every part of a request is checked, and a name is masked wherever it stands in it.

  python3 tests/test_whole_request.py
"""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from airlock import config, detect  # noqa: E402
from airlock.engine import Blocked, Engine  # noqa: E402

KEY = "sk-ant-" + "Q7x" * 10
NAME, OTHER, MAIL = "Northwind Health", "Oluwaseun Adebayo", "seun@kestrelfoods.example"
TABLE = f"name,email\n{OTHER},{MAIL}\n"
HASH = "67ae45ea573140321fa7ef44644c6bd0"
HERE = "/srv/Northwind Health/app"


def engine(lm=None, **extra):
    home = Path(tempfile.mkdtemp(prefix="airlock-whole-"))
    os.chdir(home)  # the engine also reads .env files from the current folder
    (home / "c.json").write_text(json.dumps({
        "default_identity": "work", "local_model": {"enabled": False}, "desktop_notifications": False,
        "identities": {"work": {"denylist": [NAME]}}, **extra}))
    e = Engine(config.load(str(home / "c.json")), home / "home", lm, log=lambda m: e.logged.append(m))
    e.logged = []
    return e


def user(*blocks):
    return {"role": "user", "content": [{"type": "text", "text": b} if isinstance(b, str) else b for b in blocks]}


def safeguards():
    """What Claude Code 2.1.358 sends in auto mode, with a listed name in the folder and the rules."""
    return [{"type": "dangerous_tool_use", "classifier_context": {
        "v": 1, "permission_mode": "auto", "platform": "linux", "live_cwd": HERE, "home_dir": "/home/kofi",
        "rule_roots": {"userSettings": "/home/kofi/.claude", "projectSettings": HERE},
        "trusted_directories": {"primary": {"path": HERE, "resolved": [HERE]}, "additional": [], "network": [],
                                "block_reads_outside_working_directories": False},
        "rules": {"allow": [{"rule": f"Read({HERE}/**)", "source": "localSettings"}], "deny": [], "ask": []},
        "artifacts": {"session": {"frame_env": "prod", "watch_rail": "live"}},
        "auto_mode": {"environment": [f"The client is {NAME}."]},
        "by_folder": {HERE: "trusted"},
        "user_identity": {"email": MAIL},
        "git_state": {"cwd": HERE, "root": HERE, "branch": "main", "visibility": "private",
                      "remotes": [f"git@git.example:{NAME}/app.git"]},
        "classifier_facts": {"restoresDroppedCd": "true"},
        "text_provenance": {"typed": [HASH], "unknown": "background", "instructions": [], "authors": [{"id": HASH, "author": "typed"}]},
        "refused_calls": []}}]


def ask(e, messages, **fields):
    body = {"model": "claude-x", "max_tokens": 10, "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
            "system": [{"type": "text", "text": "You are Claude Code."}], "messages": copy.deepcopy(messages), **fields}
    ctx = e.filter_request(body, {"x-claude-code-session-id": "s1"})
    return body, ctx


class Chain:
    """A model that recognises a name only once it knows the one before it, with the texts in the wrong order."""

    def __init__(self, n):
        self.names = [f"Nameling{i:02}x" for i in range(n + 1)]
        self.found = set(self.names[:1])
        self.texts = [f"{a} met {b}." for a, b in zip(self.names, self.names[1:])][::-1]

    def scan(self, text):
        here = [n for n in self.names if n in text]
        if self.found.isdisjoint(here):
            return [], False
        self.found.update(here)
        return [detect.Span(text.find(n), text.find(n) + len(n), "PERSON", n, "llm") for n in here], False


class FieldsOutsideTheChat(unittest.TestCase):
    def test_auto_mode_context_is_masked(self):
        body, ctx = ask(engine(), [user("hi")], safeguards=safeguards())
        out = json.dumps(body["safeguards"])
        for private in (NAME, "kofi", MAIL):
            self.assertNotIn(private, out)
        self.assertIn(NAME, {f.value for f in ctx.findings.values()})

    def test_it_uses_the_placeholders_of_the_chat(self):
        body, _ = ask(engine(), [user(f"Primary working directory: {HERE}")], safeguards=safeguards())
        folder = body["safeguards"][0]["classifier_context"]["live_cwd"]
        self.assertTrue(folder.startswith("/srv/[["), folder)
        self.assertIn(folder, body["messages"][0]["content"][0]["text"])

    def test_nothing_else_in_it_changes(self):
        want = safeguards()
        body, _ = ask(engine(), [user("hi")], safeguards=safeguards())
        got = body["safeguards"][0]["classifier_context"]
        self.assertEqual(list(got), list(want[0]["classifier_context"]))
        for k in ("v", "permission_mode", "platform", "classifier_facts", "text_provenance", "refused_calls"):
            self.assertEqual(got[k], want[0]["classifier_context"][k], k)
        self.assertEqual(body["safeguards"][0]["type"], "dangerous_tool_use")
        self.assertIs(got["trusted_directories"]["block_reads_outside_working_directories"], False)
        # with nothing private in it, it goes out just as it came
        clean = json.loads(json.dumps(want).replace(NAME, "shop").replace("kofi", "user").replace(MAIL, ""))
        body, _ = ask(engine(), [user("hi")], safeguards=copy.deepcopy(clean))
        self.assertEqual(body["safeguards"], clean)

    def test_modes_and_hashes_survive_a_value_that_looks_like_them(self):
        e = engine(identities={"work": {"denylist": ["auto", "linux", HASH, "claude-x"]}})
        body, _ = ask(e, [user("hi")], safeguards=safeguards())
        got = body["safeguards"][0]["classifier_context"]
        self.assertEqual((got["permission_mode"], got["platform"], got["text_provenance"]["typed"], body["model"]),
                         ("auto", "linux", [HASH], "claude-x"))

    def test_modes_survive_an_ordinary_word_learned_from_a_table(self):
        """Known values are shared by all sessions, so one bad mode would stop every later request."""
        e = engine()
        e.known.update(dict.fromkeys(("true", "prod", "live", "background", "typed", "localSettings"), "PERSON"))
        body, _ = ask(e, [user("hi")], safeguards=safeguards())
        got, want = body["safeguards"][0]["classifier_context"], safeguards()[0]["classifier_context"]
        for k in ("classifier_facts", "artifacts", "text_provenance"):
            self.assertEqual(got[k], want[k])
        self.assertEqual(got["rules"]["allow"][0]["source"], "localSettings")
        e = engine()
        ask(e, [user("| Member | Access |\n|---|---|\n| all | read |\n| summarized | read |\n| claude-y | read |\n")])
        self.assertTrue({"all", "summarized", "claude-y"} <= set(e.known), e.known)
        fields = {"context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]},
                  "thinking": {"type": "adaptive", "display": "summarized"}, "fallbacks": [{"model": "claude-y"}]}
        body, _ = ask(e, [user("hi")], **copy.deepcopy(fields))
        self.assertEqual({k: body[k] for k in fields}, fields)

    def test_a_rule_names_a_tool_as_the_tools_do(self):
        e = engine(identities={"work": {"denylist": ["northwind"]}})
        rules = {"rules": {"deny": ["mcp__northwind__delete", "mcp__northwind", "Read(/srv/northwind/**)"]}}
        body, _ = ask(e, [user("hi")], tools=[{"name": "mcp__northwind__find"}], safeguards=[copy.deepcopy(rules)])
        got = body["safeguards"][0]["rules"]["deny"]
        self.assertEqual(got[:2], rules["rules"]["deny"][:2])
        self.assertNotIn("northwind", got[2])
        e.known["Bash"] = "PERSON"  # from a table
        body, _ = ask(e, [user("hi")], tools=[{"name": "Bash"}], safeguards=[{"allow": ["Bash(ls northwind)", "Bash"]}])
        self.assertEqual(body["safeguards"][0]["allow"], ["Bash(ls [[TERM_1]])", "Bash"])
        body, _ = ask(e, [user("hi")], tools=[{"name": "mcp__northwind__find"}],
                      new_field={"mcp__northwind__find(x northwind)": 1})
        self.assertRegex(list(body["new_field"])[0], r"^mcp__northwind__find\(x \[\[TERM_1\]\]\)$")
        body, _ = ask(e, [user("hi")], tools=[{"name": "mcp__crm__find"}], safeguards=[
            {"allow": [f"mcp__crm__{KEY}", f"mail mcp__crm__{MAIL}", "Bash(token=mcp__crm__Zx9qLm42PwTr81 run)"]}])
        for private in (KEY, MAIL, "Zx9qLm42PwTr81"):  # glued to a tool's name, but not a name
            self.assertNotIn(private, json.dumps(body))
        for text in ("mcp__crm__api_key=Xk9vQ2mZ7pL4tR8w", "use mcp__crm__token: Xk9vQ2mZ7pL4tR8w here"):
            body, _ = ask(engine(), [user("hi")], tools=[{"name": "mcp__crm__find"}], safeguards=[{"allow": [text]}])
            self.assertNotIn("Xk9vQ2mZ7pL4tR8w", json.dumps(body))  # only the name before it gives it away
        body, _ = ask(e, [user("hi")], safeguards=[copy.deepcopy(rules)])  # no such tool: nothing to match
        self.assertNotIn("northwind", json.dumps(body))

    def test_keys_that_hold_private_text(self):
        e = engine()
        body, _ = ask(e, [user("hi")], new_field={HERE: 1, "/srv/[[TERM_1]]/app": 2, KEY: 3, "555-123-4567": 4})
        self.assertEqual(sorted(body["new_field"].values()), [1, 2, 3, 4])
        for private in (NAME, KEY, "555-123-4567"):
            self.assertNotIn(private, json.dumps(body["new_field"]))
        body, _ = ask(e, [user("hi")], new_field={"/x/a@b.example/y": 1, "/x/a@b.example/y ": 2})
        self.assertEqual(len(body["new_field"]), 2)

    def test_two_keys_that_look_the_same_once_masked(self):
        e = engine()
        ask(e, [user(HERE)])
        ph = next(iter(e.vaults.values())).by_value[NAME]
        body, _ = ask(e, [user("hi")], new_field={HERE.replace(NAME, ph): 1, HERE: 2})
        self.assertEqual(list(body["new_field"].values()), [1, 2])
        self.assertNotIn(NAME, json.dumps(body))

    def test_a_placeholder_written_in_another_field_gets_no_other_meaning(self):
        body, _ = ask(engine(), [user(f"mail {MAIL}")], safeguards=[{"note": "[[EMAIL_1]]"}])
        self.assertNotIn("[[EMAIL_1]]", body["messages"][0]["content"][0]["text"])

    def test_a_folder_of_another_identity_is_masked_but_does_not_block(self):
        e = engine(identities={"work": {"denylist": []}, "personal": {"denylist": [NAME]}})
        body, ctx = ask(e, [user("hi")], safeguards=safeguards())
        self.assertNotIn(NAME, json.dumps(body))
        self.assertEqual(e.check_cross(ctx), [])

    def test_a_form_that_cannot_be_checked_is_refused(self):
        for k in ("system", "tools"):
            with self.subTest(k=k), self.assertRaises(Blocked):
                ask(engine(), [user("hi")], **{k: {"text": NAME}})
            self.assertNotIn(NAME, json.dumps(ask(engine(), [user("hi")], **{k: [NAME]})[0]))

    def test_text_where_a_mode_belongs(self):
        e = engine()
        e.known["kofi"] = "USER"
        body, _ = ask(e, [user("hi")],
                      new_field={"id": NAME, "type": NAME, "visibility": KEY, "model": [NAME]},
                      context_management={"guide": NAME, "edits": [{"type": "x", "note": NAME, "instructions": "kofi"}]},
                      output_config={"effort": "high", "notes": NAME, "format": {"type": "json_schema", "hint": NAME}},
                      output_format=f"like {NAME}", system=[{"type": "new", "text": NAME}])
        for private in (NAME, KEY, "kofi"):
            self.assertNotIn(private, json.dumps(body))
        ids = {"id": "03907592-9207-4365-b85f-e93110d5be2d"}  # its digits can look like a card number
        self.assertEqual(ask(engine(), [user("hi")], new_field=ids)[0]["new_field"], ids)
        for odd in (5, "all", None, {"edits": 5}):
            self.assertEqual(ask(engine(), [user("hi")], context_management=odd)[0]["context_management"], odd)

    def test_a_field_does_not_say_who_wrote_a_placeholder(self):
        """After a restart an old answer holds [[KEY_1]]: a file write with it is refused, also when a field repeats it."""
        e = engine()
        old = [{"role": "assistant", "content": [{"type": "text", "text": "k is [[KEY_1]]"}]}, user("hi")]
        _, ctx = ask(e, old, safeguards=[{"refused_calls": ["[[KEY_1]]"], "by": {"/srv/[[EMAIL_1]]/x": 1}}])
        self.assertTrue(ctx.vault.stands_for_a_value("[[KEY_1]]"))
        body, _ = ask(e, [user(f"mail {MAIL}")], safeguards=[{"by": {"/srv/[[EMAIL_1]]/x": 1}}])
        self.assertNotIn("[[EMAIL_1]]", body["messages"][0]["content"][0]["text"])

    def test_a_field_airlock_does_not_know_is_masked(self):
        body, _ = ask(engine(), [user("hi")], some_new_field={"notes": [{"text": f"for {NAME}"}]},
                      context_management={"edits": [{"type": "compact", "instructions": f"keep {NAME}"}]})
        self.assertNotIn(NAME, json.dumps(body))

    def test_the_schema_of_an_answer_keeps_its_field_names(self):
        schema = {"type": "object", "required": ["client"], "properties": {
            "client": {"type": "string", "enum": [NAME], "description": f"{NAME} or another"}}}
        body, _ = ask(engine(), [user("hi")], output_format={"type": "json_schema", "schema": copy.deepcopy(schema)})
        self.assertNotIn(NAME, json.dumps(body["output_format"]))
        self.assertEqual(body["output_format"]["schema"]["required"], ["client"])
        same = {"type": "object", "required": ["northwind"], "properties": {"northwind": {"type": "string"}}}
        body, _ = ask(engine(identities={"work": {"denylist": ["northwind"]}}), [user("hi")],
                      output_format={"type": "json_schema", "schema": copy.deepcopy(same)})
        self.assertEqual(body["output_format"]["schema"], same)
        body, _ = ask(engine(), [user("hi")], output_config={
            "effort": "high", "format": {"type": "json_schema", "schema": schema, "description": f"For {NAME}"}})
        self.assertNotIn(NAME, json.dumps(body["output_config"]))
        self.assertEqual(body["output_config"]["effort"], "high")
        self.assertEqual(body["output_config"]["format"]["type"], "json_schema")
        self.assertEqual(body["output_config"]["format"]["schema"]["required"], ["client"])
        self.assertIn("client", body["output_config"]["format"]["schema"]["properties"])

    def test_a_private_name_of_a_key_is_reported(self):
        e = engine(identities={"work": {"denylist": ["northwind"]}})
        ask(e, [user("hi")], safeguards=[{"type": "x", "mcp": {"northwind": "on"}}])
        self.assertTrue(any("'no...d'). Names can't be masked" in m for m in e.logged), e.logged)


class ANameRecognisedLate(unittest.TestCase):
    def test_it_is_masked_where_it_stood_before(self):
        body, ctx = ask(engine(), [
            user(f"Call {OTHER} about the renewal."),
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                               "input": {"q": f"notes on {OTHER}"}}]},
            user({"type": "tool_result", "tool_use_id": "t1", "content": TABLE})],
            system=[{"type": "text", "text": f"The user works with {OTHER}."}])
        out = json.dumps(body)
        self.assertNotIn("Adebayo", out)
        ph = ctx.vault.by_value[OTHER]
        self.assertEqual((json.dumps(body["messages"]) + body["system"][0]["text"]).count(ph), 4)
        self.assertEqual(body["messages"][0]["content"][0]["text"], f"Call {ph} about the renewal.")

    def test_the_first_request_goes_out_like_the_second(self):
        e = engine()
        chat = [user(f"Call {OTHER}."), user(TABLE)]
        self.assertEqual(ask(e, chat, safeguards=safeguards())[0], ask(e, chat, safeguards=safeguards())[0])

    def test_a_longer_name_around_one_that_was_masked(self):
        """The first name alone is known: the surname next to it must not stay behind."""
        e = engine(identities={"work": {"denylist": ["Oluwaseun"]}})
        body, _ = ask(e, [user(f"Call {OTHER}."), user(TABLE)])
        self.assertNotIn("Adebayo", json.dumps(body))

    def test_a_name_found_in_another_field(self):
        body, _ = ask(engine(), [user("Ask kofi, he knows.")], safeguards=safeguards())
        self.assertNotIn("kofi", json.dumps(body))

    def test_a_tool_may_still_get_back_what_it_offers(self):
        e = engine()
        tool = {"name": "mcp__crm__find", "input_schema": {"type": "object", "properties": {
            "who": {"type": "string", "enum": [OTHER]}}}}
        body, ctx = ask(e, [user(TABLE)], tools=[tool])
        self.assertNotIn("Adebayo", json.dumps(body))
        self.assertIn(ctx.vault.by_value[OTHER], ctx.vault.offered["mcp__crm__find"])

    def test_what_the_check_remembers_is_the_text_as_you_wrote_it_once(self):
        _, ctx = ask(engine(), [user(f"Call {OTHER}."), user(TABLE)])
        self.assertEqual([t for t, _ in ctx.texts_for_shingles], [f"Call {OTHER}.", TABLE])
        self.assertEqual(ctx.common_texts, ["You are Claude Code."])

    def test_a_dropped_image_counts_once(self):
        image = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}
        _, ctx = ask(engine(), [user(image, f"Call {OTHER}."), user(TABLE)])
        self.assertEqual(ctx.images_dropped, 1)

    def test_the_note_on_placeholders_is_there_once_and_whole(self):
        from airlock.engine import PLACEHOLDER_NOTE
        body, _ = ask(engine(), [user(f"Call {OTHER}."), user(TABLE)])
        self.assertEqual([b["text"] for b in body["system"]], ["You are Claude Code.", PLACEHOLDER_NOTE])
        body, _ = ask(engine(), [user(f"Call {OTHER}."), user(TABLE)], system="Hello.")
        self.assertEqual(body["system"], f"Hello.\n\n{PLACEHOLDER_NOTE}")

    def test_only_texts_with_the_late_name_are_checked_again(self):
        class Model:
            asked = []

            def scan(self, text):
                self.asked.append(text)
                i = text.find("Adwoa Mensima")
                return ([detect.Span(i, i + 13, "PERSON", "Adwoa Mensima", "llm")]
                        if i >= 0 and "client" in text else []), False

        lm = Model()
        other = f"Mail {MAIL} instead."
        e = engine(lm)
        ask(e, [user(MAIL)])
        body, _ = ask(e, [user("See Adwoa Mensima."), user("Nothing here."), user(other),
                          user("The client is Adwoa Mensima.")])
        self.assertNotIn("Mensima", json.dumps(body))
        self.assertEqual([lm.asked.count(t) for t in ("Nothing here.", other, "See Adwoa Mensima.")], [1, 1, 2])

    def test_one_find_that_leads_to_the_next(self):
        body, _ = ask(engine(Chain(5)), [user(t) for t in Chain(5).texts])
        self.assertNotIn("Nameling", json.dumps(body))

    def test_finds_of_other_sessions_do_not_start_it_over(self):
        e = engine()
        real, n = e.redact, [0]

        def redact(*a, **k):  # another session finds something with each text
            n[0] += 1
            e.known[f"Stranger{n[0]:04}x"] = "PERSON"
            return real(*a, **k)
        with mock.patch.object(e, "redact", redact):
            body, _ = ask(e, [user("Nothing private here.")])
            self.assertLess(n[0], 10)
            self.assertEqual(body["messages"][0]["content"][0]["text"], "Nothing private here.")

    def test_a_chain_without_end_is_refused(self):
        with self.assertRaisesRegex(Blocked, "Nothing was sent"):
            ask(engine(Chain(40)), [user(t) for t in Chain(40).texts])

    def test_one_text_in_two_places_is_judged_in_each(self):
        """The same words in the system prompt, in the chat and in a file: only the last two are shared context."""
        who = {"identities": {"work": {"denylist": []}, "personal": {"denylist": [NAME]}}}
        reminder = f"<system-reminder>{NAME}</system-reminder>"
        result = {"type": "tool_result", "tool_use_id": "t", "content": reminder}
        for messages, system, crosses in (([user("hi")], reminder, False), ([user(reminder)], reminder, False),
                                          ([user(reminder, result)], reminder, True), ([user(NAME)], NAME, True)):
            e = engine(**who)
            ask(e, [user(NAME)])  # known already, so the check below doesn't start over
            _, ctx = ask(e, messages, system=system)
            self.assertEqual(bool(e.check_cross(ctx)), crosses, (messages, system))

    def test_one_text_the_model_reads_in_one_place_only(self):
        """The model doesn't read the system prompt or its own answers: that can't stand for what you wrote."""
        for before in ({"system": "TEXT"}, {"messages": [{"role": "assistant", "content": "TEXT"}]}):
            lm = Chain(1)
            before = json.loads(json.dumps(before).replace("TEXT", lm.texts[-1]))
            body, _ = ask(engine(lm), before.pop("messages", []) + [user(lm.texts[-1])], **before)
            self.assertNotIn("Nameling", json.dumps(body))


if __name__ == "__main__":
    unittest.main(verbosity=2)
