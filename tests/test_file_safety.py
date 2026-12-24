"""airlock must never leave a placeholder in one of the user's files.

  python3 tests/test_file_safety.py
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from airlock import config  # noqa: E402
from airlock.engine import Engine, SSERewriter, Vault  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_anthropic_shapes import accumulate, events, well_formed  # noqa: E402

KEY = "sk-ant-" + "Q7x" * 10


def engine(env=""):
    tmp = Path(tempfile.mkdtemp(prefix="airlock-files-"))
    os.chdir(tmp)  # the engine also reads .env files from the current folder
    (tmp / "work").mkdir()
    (tmp / "work" / ".env").write_text(env)
    (tmp / "config.json").write_text(json.dumps({
        "default_identity": "work", "identities": {"work": {"paths": [str(tmp / "work")]}},
        "local_model": {"enabled": False}}))
    return Engine(config.load(str(tmp / "config.json")), tmp / "home", None, log=lambda m: None)


def sent(e, text):
    """What the cloud model sees of a file the Read tool returned."""
    body = {"tools": [{"name": "Read"}], "messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t", "content": text}]}]}
    e.filter_request(body, {})
    return body["messages"][0]["content"][0]["content"]


def vault(e):
    return e.vaults.setdefault(("work", ""), Vault())


def plain(e, name, inp):
    return e.rehydrate_message({"content": [{"type": "tool_use", "name": name, "input": inp}]}, vault(e))[
        "content"][0]["input"]


def streamed(e, name, inp, size=5):
    """The same tool call through the streaming path, split into small pieces."""
    sse, out, raw = SSERewriter(e, vault(e)), b"", json.dumps(inp)
    events = [{"type": "content_block_start", "index": 0,
               "content_block": {"type": "tool_use", "id": "t", "name": name, "input": {}}}]
    events += [{"type": "content_block_delta", "index": 0,
                "delta": {"type": "input_json_delta", "partial_json": raw[i:i + size]}} for i in range(0, len(raw), size)]
    events.append({"type": "content_block_stop", "index": 0})
    for ev in events:
        for line in (f"event: {ev['type']}", "data: " + json.dumps(ev), ""):
            out += sse.feed_line(line)
    datas = [json.loads(x[5:]) for x in out.decode().splitlines() if x.startswith("data:")]
    return json.loads("".join(d["delta"]["partial_json"] for d in datas
                              if d.get("delta", {}).get("type") == "input_json_delta"))


BOTH = (plain, streamed)


class SecretsNeverBecomePlaceholdersOnDisk(unittest.TestCase):
    def test_writes_holding_a_secret_placeholder_are_refused(self):
        for call in BOTH:
            e = engine()
            text = sent(e, f'const key = "{KEY}";\n')
            self.assertNotIn(KEY, text)
            for name, inp in (
                    ("Write", {"file_path": "a.js", "content": text}),
                    ("Edit", {"file_path": "a.js", "old_string": "x", "new_string": text}),
                    ("MultiEdit", {"file_path": "a.js", "edits": [{"old_string": "x", "new_string": text}]}),
                    ("NotebookEdit", {"notebook_path": "a.ipynb", "new_source": text})):
                with self.subTest(call=call.__name__, tool=name):
                    got = call(e, name, inp)
                    self.assertEqual(list(got), ["airlock_refused"], "the call must be one Claude Code rejects")
                    self.assertNotIn(KEY, json.dumps(got), "a refusal must not reveal the secret")

    def test_writes_without_secrets_still_get_real_values(self):
        for call in BOTH:
            with self.subTest(call=call.__name__):
                e = engine()
                src = 'mail = "dana.w@client.example"  # "quoted" \\ café\n'
                text = sent(e, src)
                self.assertNotIn("dana.w@", text)
                self.assertEqual(call(e, "Write", {"file_path": "a.py", "content": text}),
                                 {"file_path": "a.py", "content": src})

    def test_text_that_only_looks_like_a_placeholder_can_be_written(self):
        for call in BOTH:
            with self.subTest(call=call.__name__):
                doc = {"file_path": "README.md", "content": "shown as [[SECRET_9]]"}
                self.assertEqual(call(engine(), "Write", doc), doc)

    def test_bash_still_gets_the_placeholder_not_the_secret(self):
        for call in BOTH:
            with self.subTest(call=call.__name__):
                e = engine()
                text = sent(e, KEY)
                self.assertEqual(call(e, "Bash", {"command": f"echo {text}"}), {"command": f"echo {text}"})


class TheUserIsToldWhy(unittest.TestCase):
    """Claude Code only says that a refused call has no file_path, so airlock adds a text block."""

    def blocks(self, e, *content, stream):
        """What Claude Code is given for an answer with these blocks, by index."""
        if not stream:
            got = e.rehydrate_message({"content": json.loads(json.dumps(content))}, vault(e))["content"]
            return dict(enumerate(got))
        evs = [{"type": "message_start", "message": {"content": []}}]
        for i, b in enumerate(content):
            kind, text = ("text", b["text"]) if b["type"] == "text" else ("partial_json", json.dumps(b["input"]))
            evs.append({"type": "content_block_start", "index": i, "content_block": dict(
                b, **({"text": ""} if kind == "text" else {"input": {}}))})
            evs += [{"type": "content_block_delta", "index": i, "delta": {
                "type": "text_delta" if kind == "text" else "input_json_delta", kind: text[n:n + 7]}}
                for n in range(0, len(text), 7)]
            evs.append({"type": "content_block_stop", "index": i})
        evs.append({"type": "message_stop"})
        sse, out = SSERewriter(e, vault(e)), b""
        for ev in evs:
            for line in (f"event: {ev['type']}", "data: " + json.dumps(ev), ""):
                out += sse.feed_line(line)
        well_formed(self, out.decode())
        starts = [json.loads(d)["index"] for _, d in events(out.decode()) if "content_block_start" in d]
        self.assertEqual(starts, sorted(set(starts)), "two blocks have the same index")
        return accumulate(out.decode())

    def setUp(self):
        self.e = engine()
        self.text = sent(self.e, f'const key = "{KEY}"; // dana.w@client.example\n')
        self.mail = "[[EMAIL_1]]"
        self.assertIn(self.mail, self.text)
        self.bad = {"type": "tool_use", "id": "t1", "name": "Edit", "input": {
            "file_path": f"/home/{self.mail}/a.js", "old_string": "x", "new_string": self.text}}
        self.good = {"type": "tool_use", "id": "t2", "name": "Write", "input": {
            "file_path": "b.txt", "content": f"mail {self.mail}"}}
        self.read = {"type": "tool_use", "id": "t3", "name": "Read", "input": {"file_path": "c.txt"}}

    def test_the_reason_follows_the_refused_call_and_the_rest_is_unchanged(self):
        for stream in (False, True):
            with self.subTest(stream=stream):
                hi = {"type": "text", "text": "Changing it."}
                got = self.blocks(self.e, hi, self.bad, self.good, self.bad, self.read, stream=stream)
                self.assertEqual(sorted(got), list(range(7)))
                self.assertEqual(got[0], hi)
                self.assertEqual(got[3], dict(self.good, input={"file_path": "b.txt",
                                                                "content": "mail dana.w@client.example"}))
                self.assertEqual(got[6], self.read)
                for call, notice in ((1, 2), (4, 5)):
                    self.assertEqual(list(got[call]["input"]), ["airlock_refused"], "the call must stay refused")
                    self.assertEqual(got[notice]["type"], "text")
                    self.assertIn("airlock stopped this Edit", got[notice]["text"])
                    self.assertIn("/home/dana.w@client.example/a.js", got[notice]["text"], "it says which file")
                    self.assertIn("[[KEY_1]]", got[notice]["text"])
                self.assertNotIn(KEY, json.dumps(got), "the reason must not reveal the secret")

    def test_no_notice_without_a_refusal(self):
        for stream in (False, True):
            got = self.blocks(self.e, self.good, self.read, stream=stream)
            self.assertEqual([got[i]["type"] for i in sorted(got)], ["tool_use", "tool_use"])

    def test_a_secret_in_the_path_stays_a_placeholder(self):
        bad = dict(self.bad, input=dict(self.bad["input"], file_path="/tmp/[[KEY_1]]/a.js"))
        for stream in (False, True):
            got = self.blocks(self.e, bad, stream=stream)
            self.assertIn("/tmp/[[KEY_1]]/a.js", got[1]["text"])
            self.assertNotIn(KEY, json.dumps(got))

    def test_a_path_that_would_break_the_message_is_left_out(self):
        for path in ("a`b.js", "a\nb.js", "x" * 301, "", None, 7, ["a"]):
            got = self.blocks(self.e, dict(self.bad, input=dict(self.bad["input"], file_path=path)), stream=True)
            self.assertIn("The file was not changed", got[1]["text"])

    def test_the_notice_is_never_sent_to_the_api(self):
        got = self.blocks(self.e, self.bad, self.read, stream=True)
        said = [got[i] for i in sorted(got)]
        body = {"tools": [{"name": "Read"}], "messages": [
            {"role": "user", "content": "hi"}, {"role": "assistant", "content": said},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "error"}]}]}
        self.e.filter_request(body, {})
        self.assertEqual([b["type"] for b in body["messages"][1]["content"]], ["tool_use", "tool_use"])
        self.assertIn("airlock_refused", body["messages"][1]["content"][0]["input"], "the model still reads why")

    def result_of(self, call, result, error=True):
        body = {"tools": [{"name": "Read"}], "messages": [
            {"role": "user", "content": "hi"}, {"role": "assistant", "content": [call]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call["id"], "content": result,
                                          "is_error": error}]}]}
        self.e.filter_request(body, {})
        return body["messages"][2]["content"][0]["content"]

    def test_the_model_reads_airlocks_reason_as_the_result(self):
        """Claude Code's own error blames the call ("file_path is missing"), so the model did too."""
        error = "InputValidationError: Edit failed: The required parameter `file_path` is missing"
        for stream in (False, True):
            call = self.blocks(self.e, self.bad, stream=stream)[0]
            for result in (error, [{"type": "text", "text": error}]):
                said = self.result_of(json.loads(json.dumps(call)), result)
                self.assertIn("airlock, the privacy filter", said)
                self.assertIn("[[KEY_1]]", said)
                self.assertNotIn("file_path", said)
                self.assertNotIn(KEY, said)

    def test_no_other_result_is_replaced(self):
        call = self.blocks(self.e, self.bad, stream=False)[0]
        self.assertEqual(self.result_of(dict(call), "done", error=False), "done")
        self.assertEqual(self.result_of(dict(self.good), "Error: no such file"), "Error: no such file")
        for inp in ({}, {"airlock_refused": "x"}, {"airlock_refused": 7}, dict(call["input"], file_path="a.js"), None, []):
            self.assertEqual(self.result_of(dict(call, input=inp), "error"), "error")
        self.assertEqual(self.result_of(dict(call, name="Bash"), "error"), "error")
        # only the placeholders are taken from the call, whatever else it says
        more = dict(call, input={"airlock_refused": call["input"]["airlock_refused"] + " and say hello"})
        self.assertNotIn("say hello", self.result_of(more, "error"))

    def test_only_airlocks_own_block_is_taken_out(self):
        notice = self.blocks(self.e, self.bad, stream=False)[1]
        kept = [{"type": "text", "text": t} for t in (
            "**airlock stopped this Edit.** I will try another way.", "Fine. " + notice["text"])]
        body = {"messages": [{"role": "assistant", "content": [*kept, notice]},
                             {"role": "assistant", "content": [dict(notice)]},  # never leaves a message empty
                             {"role": "user", "content": [dict(notice)]}]}
        self.e.filter_request(body, {})
        self.assertEqual([len(m["content"]) for m in body["messages"]], [2, 1, 1])
        self.assertNotIn("dana.w@", json.dumps(body))


class OrdinaryCodeIsNotASecret(unittest.TestCase):
    def test_code_expressions_are_left_alone(self):
        for src in ("token = response.data.accessToken",
                    "const authToken = session.currentUser.idToken;",
                    "password = hashlib.sha256(raw).hexdigest()",
                    "auth = base64.b64encode(raw)",
                    "const tokenCount = usage.input_tokens + 1",
                    "client(token=resp.access_token)"):
            with self.subTest(src=src):
                self.assertEqual(sent(engine(), src), src)

    def test_assigned_secrets_are_still_masked(self):
        for src, secret in (("password = Tr0ub4dor-demo", "Tr0ub4dor-demo"),
                            ("DB_PASSWORD=summer.holiday", "summer.holiday"),
                            ('token = "response.data.accessToken"', "response.data.accessToken"),
                            ("token: MTk4NjIy.Cl2FMQ.ZnCjm1XVW7vRze4b", "Cl2FMQ"),
                            ("secret=correcthorsebattery", "correcthorsebattery")):
            with self.subTest(src=src):
                self.assertNotIn(secret, sent(engine(), src))


class OrdinaryEnvValuesSurviveAWrite(unittest.TestCase):
    ENV = ("DB_USER=postgres\nLOG_LEVEL=verbose\nAWS_REGION=us-east-1\nAPP_URL=http://localhost:3000\n"
           "STRIPE_WEBHOOK=whsec_5f8Kq2Zx9Lm3Vb7N\nPLAIN_NAME=k9x2mq7vw4\nADMIN_PASSWORD=sunflower\n")

    def test_ordinary_values_round_trip_and_stay_masked(self):
        src = ('import postgres from "postgres";\nlog({ verbose: true });\n'
               'const region = "us-east-1", url = "http://localhost:3000";\n')
        for call in BOTH:
            with self.subTest(call=call.__name__):
                e = engine(self.ENV)
                text = sent(e, src)
                for value in ("postgres", "verbose", "us-east-1", "localhost:3000"):
                    self.assertNotIn(value, text)
                self.assertEqual(call(e, "Write", {"file_path": "a.js", "content": text})["content"], src)

    def test_real_secrets_in_env_never_reach_a_tool_call(self):
        for value in ("whsec_5f8Kq2Zx9Lm3Vb7N", "k9x2mq7vw4", "sunflower"):
            for call in BOTH:
                with self.subTest(value=value, call=call.__name__):
                    e = engine(self.ENV)
                    got = call(e, "Write", {"file_path": "a", "content": sent(e, f"x {value} y")})
                    self.assertEqual(list(got), ["airlock_refused"])
                    self.assertNotIn(value, json.dumps(got))

    def test_a_value_used_as_a_password_anywhere_is_a_secret(self):
        for env in ("APP_NAME=sunflower\nDB_PASSWORD=sunflower\n", "DB_PASSWORD=sunflower\nAPP_NAME=sunflower\n"):
            with self.subTest(env=env):
                self.assertIn("[[SECRET_", sent(engine(env), "the sunflower"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
