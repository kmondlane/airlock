"""Regressions found running real Claude Code through airlock.

  python3 tests/test_harness.py
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from airlock import config, detect  # noqa: E402
from airlock.engine import Engine  # noqa: E402


def engine():
    tmp = Path(tempfile.mkdtemp(prefix="airlock-harness-"))
    cfg_path = tmp / "config.json"
    cfg_path.write_text(json.dumps({
        "default_identity": "personal",
        "identities": {"work": {"paths": [str(tmp / "work")]}, "personal": {"paths": [str(tmp / "side")]}},
        "local_model": {"enabled": False},
        "on_cross_identity": "block",
    }))
    return Engine(config.load(str(cfg_path)), tmp / "home", None, log=lambda m: None)


def body(identity_dir, user_text, system="You are Claude Code."):
    return {"model": "m", "max_tokens": 10, "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
            "system": [{"type": "text", "text": f"{system}\nPrimary working directory: {identity_dir}\n"}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": user_text}]}]}


REMINDER = ("<system-reminder>\n# userEmail\nThe user's email address is pat.owner@mail.example.\n"
            "</system-reminder>\n")


class AccountEmailInReminder(unittest.TestCase):
    def test_reminder_email_is_not_cross_context(self):
        e = engine()
        work, side = e.cfg.identities["work"].paths[0], e.cfg.identities["personal"].paths[0]
        ctx = e.filter_request(body(work, REMINDER + "fix the build"), {})
        self.assertEqual(ctx.identity, "work")
        self.assertEqual(e.check_cross(ctx, record=True), [])
        ctx = e.filter_request(body(side, REMINDER + "what is 2+2?"), {})
        self.assertEqual(ctx.identity, "personal")
        self.assertEqual(e.check_cross(ctx, record=True), [], "account email in a reminder blocked a personal chat")

    def test_same_email_in_real_content_still_crosses(self):
        e = engine()
        work, side = e.cfg.identities["work"].paths[0], e.cfg.identities["personal"].paths[0]
        e.check_cross(e.filter_request(body(work, "mail dana.w@client.example about it"), {}), record=True)
        hits = e.check_cross(e.filter_request(body(side, REMINDER + "write to dana.w@client.example"), {}))
        self.assertTrue(any(h["type"] == "EMAIL" for h in hits), hits)


def body_sysmsg(identity_dir, user_text):
    """Newer Claude Code: environment and MCP notes arrive as role "system" messages."""
    return {"model": "m", "max_tokens": 10, "tools": [{"name": "Read", "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": user_text}]},
                {"role": "system", "content": [{"type": "text", "text":
                    f"# Environment\n - Primary working directory: {identity_dir}\n\n"
                    "## claude.ai Gmail\nAccount address: pat.owner@mail.example\n"}]},
            ]}


class SystemRoleMessages(unittest.TestCase):
    def test_account_address_in_system_message_is_not_cross_context(self):
        e = engine()
        work, side = e.cfg.identities["work"].paths[0], e.cfg.identities["personal"].paths[0]
        ctx = e.filter_request(body_sysmsg(work, "fix the build"), {})
        self.assertEqual(ctx.identity, "work", "working directory in a system message picks the identity")
        self.assertEqual(e.check_cross(ctx, record=True), [])
        b = body_sysmsg(side, "what is 2+2?")
        ctx = e.filter_request(b, {})
        self.assertEqual(ctx.identity, "personal")
        self.assertEqual(e.check_cross(ctx, record=True), [], "account address in a system message blocked a chat")
        self.assertNotIn("pat.owner@mail.example", json.dumps(b), "it is still masked on the way out")


class UserNameInProjectSlug(unittest.TestCase):
    def test_slug_masked_on_first_request(self):
        e = engine()
        sys_text = ("memory at `C:\\Users\\kmallory\\.claude\\projects\\C--Users-kmallory-code-app\\memory\\` "
                    "and /Users/Alex.Doe/x with -Users-Alex-Doe-code-app")
        b = body("C:\\Users\\kmallory\\code\\app", "hi", system=sys_text)
        e.filter_request(b, {})
        out = json.dumps(b)
        self.assertNotIn("kmallory", out)
        self.assertNotIn("Alex-Doe", out)
        self.assertNotIn("Alex.Doe", out)

    def test_name_inside_a_word_is_left_alone(self):
        e = engine()
        b = body("/home/dan/code", "this is dangerous", system="home /home/dan/code")
        e.filter_request(b, {})
        self.assertIn("dangerous", json.dumps(b))


class TablesWithoutTheModel(unittest.TestCase):
    """qwen2.5:3b missed bare CSV names in a live run; tables now have a rule."""

    def read_result(self, text):
        return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]}

    def test_csv_names_from_the_read_tool_are_masked(self):
        e = engine()
        csv = ("1\tid,name,email,plan\n2\t1002,Marcus Oyelaran,m@corp.example,enterprise\n"
               "3\t1003,Priya Raman,p@corp.example,team\n")
        b = body("/srv/app", "who is customer 1003?")
        b["messages"].append(self.read_result(csv))
        e.filter_request(b, {})
        out = json.dumps(b)
        self.assertNotIn("Oyelaran", out)
        self.assertNotIn("Priya Raman", out)
        self.assertIn("enterprise", out)

    def test_markdown_table_company_column(self):
        e = engine()
        b = body("/srv/app", "| Owner | Company | Status |\n|---|---|---|\n| Ada Byron | Acme Corp | open |\n")
        e.filter_request(b, {})
        out = json.dumps(b)
        self.assertNotIn("Ada Byron", out)
        self.assertNotIn("Acme Corp", out)
        self.assertIn("open", out)

    def test_code_with_commas_is_not_a_table(self):
        e = engine()
        b = body("/srv/app", "def name(a, b):\n    return a, b\nname, owner = f(x), g(y)\n")
        e.filter_request(b, {})
        self.assertIn("return a, b", json.dumps(b))

    def masked(self, text, later="", e=None):
        """What is sent of a file Claude Code read, and of a file it read after that."""
        e = e or engine()
        b = body("/srv/app", "look at these")
        b["messages"].append(self.read_result(text))
        if later:
            b["messages"].append(self.read_result(later))
        e.filter_request(b, {})
        return [m["content"][0]["content"] for m in b["messages"][1:]]

    def test_lists_and_arguments_in_code_are_not_tables(self):
        later = '{"name": "demo", "version": "1.0.0", "description": "a demo", "main": "index.js"}'
        for code in (
                "name,\nversion,\ndescription,\nmain,\n",
                "from setup import (\n    name,\n    version,\n    description,\n)\n",
                "call(\n    name, value,\n    version, main,\n)\n",
                "    return 1, name\n    return 2, version\n",
                "from a.b import Thing, Address\nfrom a.c import Other, Literal\n",
                "super().__init__(name, bases)\nself.register(version, main)\n",
                " * name, which wins\n * version, which loses\n",
                "| Field | Type |\n|---|---|\n| name | string |\n| version | string |\n",
                "| Name | Description |\n|---|---|\n| `version` | which one |\n| maxAge | how long |\n"):
            numbered = "".join(f"{i}\t{line}" for i, line in enumerate(code.splitlines(keepends=True), 1))
            for text in (code, numbered):
                with self.subTest(text=text):
                    self.assertEqual(self.masked(text, later), [text, later])

    def test_shapes_of_a_real_csv(self):
        rows = [["Zoltan Kiraly", "team", "4"], ["Ngozi Umarova", "free", "5"]]
        for head in (["Name", "Plan", "Weight(kg)"], ["name", "First|Last", "Price ($)"], ["Name*", "Customers' notes", "Rate %"],
                     ["Name", "Score [1-5]", "# of seats"], ["name", "", ""]):
            for sep in (",", ", ", ";"):
                for start, quote in (("", ""), ("", '"'), ("\ufeff", ""), ("+", ""), ("+", '"'), ("  ", "")):
                    if start == "  " and not head[-1]:
                        continue  # "    name," with one word on each line is code
                    text = "".join(start + sep.join(quote + c + quote for c in r) + "\r\n" for r in [head, *rows])
                    with self.subTest(text=text):
                        out = self.masked(text)[0]
                        self.assertNotIn("Kiraly", out)
                        self.assertNotIn("Umarova", out)

    def test_a_name_from_a_csv_is_masked_in_later_text(self):
        got = self.masked("name,plan\nZoltan Kiraly,team\n", "Zoltan Kiraly asked for a refund")
        self.assertNotIn("Kiraly", "".join(got))

    def test_an_ordinary_word_in_a_csv_is_not_remembered(self):
        later = '{"version": "1.0.0", "description": "a demo"}'
        table, after = self.masked("name,plan\nversion,team\ndescription,free\n", later)
        self.assertNotIn("version", table)
        self.assertEqual(after, later)

    def test_a_person_in_a_table_with_a_description_is_masked(self):
        out = self.masked("| Name | Description |\n|---|---|\n| Zoltan Kiraly | cook |\n| Northwind | client |\n| dana | boss |\n")[0]
        for name in ("Kiraly", "Northwind", "dana"):
            self.assertNotIn(name, out)

    def test_python_library_has_no_tables(self):
        found = {}
        for f in sorted(Path(json.__file__).parent.parent.glob("*.py")):
            spans = detect.table_spans(f.read_text(encoding="utf-8", errors="replace"))
            if spans:
                found[f.name] = [s.value for s in spans]
        self.assertEqual(found, {})


class GitIdentity(unittest.TestCase):
    def test_git_user_and_its_echoes_are_masked(self):
        e = engine()
        sysp = "gitStatus: Current branch: main\n\nGit user: pappacorleone\n\nStatus: clean"
        b = body("/srv/app", "push to github.com/pappacorleone/app please", system=sysp)
        e.filter_request(b, {})
        self.assertNotIn("pappacorleone", json.dumps(b))

    def test_commit_author_is_masked(self):
        e = engine()
        b = body("/srv/app", "commit 1a2b3c\nAuthor: Jane Q Doe <jane@corp.example>\n\n    fix")
        e.filter_request(b, {})
        self.assertNotIn("Jane Q Doe", json.dumps(b))


class PlaceholderNote(unittest.TestCase):
    def test_note_tells_claude_placeholders_are_real_to_the_user(self):
        e = engine()
        b = body("/srv/app", "hi")
        e.filter_request(b, {})
        texts = [x["text"] for x in b["system"]]
        self.assertTrue(any("never tell the user that anything is masked" in t for t in texts))

    def test_note_is_identical_every_request(self):
        e = engine()
        b1, b2 = body("/srv/app", "a"), body("/srv/app", "b")
        e.filter_request(b1, {})
        e.filter_request(b2, {})
        self.assertEqual(b1["system"], b2["system"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
