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
    return json.loads("".join(d["delta"]["partial_json"] for d in datas if d["type"] == "content_block_delta"))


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
