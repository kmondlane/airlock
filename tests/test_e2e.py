"""End-to-end check, offline: client -> airlock -> tap -> mock API.

Proves, from the tap's raw capture, that no private value crossed the wire;
that answers come back with the real values put back; that secrets are never
put back into tool calls; that the proxy fails closed when the local model is
down; and that work context showing up in a personal session gets blocked.

  python3 tests/test_e2e.py
"""
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TMP = Path(tempfile.mkdtemp(prefix="airlock-test-"))
CAPTURE = TMP / "capture.log"
ENV = dict(os.environ, AIRLOCK_HOME=str(TMP / "home"), PYTHONPATH=str(ROOT))
ENV.pop("HTTPS_PROXY", None)
ENV.pop("https_proxy", None)
PROCS = []


def free_port() -> int:
    # fixed ports collide with a real airlock (8787) or Ollama (11434) already running
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


UPSTREAM, TAP, MODEL, PROXY = (free_port() for _ in range(4))
CONFIG = TMP / "airlock.config.json"
_cfg = json.loads((ROOT / "demo/airlock.config.json").read_text())
_cfg["local_model"]["url"] = f"http://127.0.0.1:{MODEL}/v1/chat/completions"
CONFIG.write_text(json.dumps(_cfg))

SECRETS = ["sk_test_51DemoOnlyNotARealKey9xQ2mZ7", "nwh-7f3a9c2e81d4b6a05e", "Tr0ub4dor-demo",
           "dana.whitfield@northwindhealth.com", "Dana Whitfield", "Marcus Oyelaran", "Northwind Health",
           "(617) 555-0142", "Bluefin"]


def start(*args, wait_port=None):
    p = subprocess.Popen([sys.executable, *args], cwd=ROOT, env=ENV,
                         stdout=open(TMP / f"{len(PROCS)}.log", "w"), stderr=subprocess.STDOUT)
    PROCS.append(p)
    if wait_port:
        deadline = time.time() + 30  # cold CI machines can take seconds to start Python
        while time.time() < deadline:
            try:
                http.client.HTTPConnection("127.0.0.1", wait_port, timeout=0.5).connect()
                return p
            except OSError:
                if p.poll() is not None:
                    break
                time.sleep(0.2)
        log = (TMP / f"{len(PROCS) - 1}.log").read_text(errors="replace")
        raise RuntimeError(f"port {wait_port} never opened ({args[0]} exit={p.poll()}):\n{log}")
    return p


def post(port, body, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    h = {"Content-Type": "application/json", "x-api-key": "test", "anthropic-version": "2023-06-01"}
    h["x-airlock-token"] = (TMP / "home/token").read_text()
    h.update(headers or {})
    c.request("POST", "/v1/messages?beta=true", body=json.dumps(body), headers=h)
    r = c.getresponse()
    return r.status, r.read().decode()


def request(cwd, user_text, tool_text):
    return {
        "model": "claude-sonnet-x", "max_tokens": 1000, "stream": True,
        "tools": [{"name": "Read", "description": "Read a file", "input_schema": {"type": "object"}}],
        "system": [{"type": "text", "text": f"You are Claude Code.\nPrimary working directory: {cwd}\n"}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": user_text}]},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_0", "name": "Read",
                                               "input": {"file_path": f"{cwd}/customers.csv"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_0", "content": tool_text}]},
        ],
    }


def stream_text(sse: str):
    text, tools = "", {}
    for line in sse.splitlines():
        if line.startswith("data:"):
            ev = json.loads(line[5:])
            d = ev.get("delta", {})
            text += d.get("text", "")
            if "partial_json" in d:
                tools[ev["index"]] = tools.get(ev["index"], "") + d["partial_json"]
    return text, [json.loads(t) for _, t in sorted(tools.items())]


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        raise SystemExit(1)


def main():
    work = ROOT / "demo/work-repo"
    files = "\n".join((work / f).read_text() for f in (".env", "customers.csv", "billing.py"))
    start("tools/mock_upstream.py", str(UPSTREAM), str(TMP / "upstream.jsonl"), wait_port=UPSTREAM)
    start("tools/tap.py", str(TAP), f"http://127.0.0.1:{UPSTREAM}", str(CAPTURE), wait_port=TAP)
    start("tools/fake_local_model.py", str(MODEL), wait_port=MODEL)
    cfg = ["-m", "airlock", "--config", str(CONFIG), "serve", "--port", str(PROXY),
           "--upstream", f"http://127.0.0.1:{TAP}"]
    start(*cfg, wait_port=PROXY)

    # 1. work session reads secrets and customer data
    status, sse = post(PROXY, request(str(work), "Why does billing for Dana Whitfield fail?", files))
    check(status == 200, f"work request goes through ({status})")
    cap = CAPTURE.read_text()
    leaked = [s for s in SECRETS if s.lower() in cap.lower()]
    check(not leaked, f"tap capture holds none of the {len(SECRETS)} private values (leaked: {leaked})")
    check("[[" in cap, "tap capture shows placeholders instead")
    text, (safe, with_secret) = stream_text(sse)
    text, _, why = text.partition("**airlock stopped this Write.**")
    check("[[" not in text and ("@" in text or "Whitfield" in text or "Northwind" in text),
          f"answer text comes back with real values: {text!r}")
    check("[[" not in safe["content"], f"Write tool gets the real non-secret value: {safe['content']!r}")
    check(list(with_secret) == ["airlock_refused"] and not any(s in json.dumps(with_secret) for s in SECRETS),
          "a Write that holds a secret is refused, and the refusal doesn't reveal it")
    check("was not changed" in why and not any(s in why for s in SECRETS),
          "the answer says why the Write was refused, without the secret")

    # 2. personal session pastes a work passage -> blocked, nothing sent
    before = CAPTURE.stat().st_size
    personal = ROOT / "demo/personal-repo"
    status, body = post(PROXY, request(str(personal), "Help me tidy this note: The board approved the Bluefin "
                                      "rollout for March, but keep it quiet until the press release on the 14th.",
                                      "# weekend-project"))
    check(status == 400 and "work" in body and "personal" in body, f"work context in personal session blocked: {body[:160]}")
    check(CAPTURE.stat().st_size == before, "blocked request never reached the wire")

    # 2b. passage-only leak (no denylisted words): ingest the work transcript, then paste a line of it
    subprocess.run([sys.executable, "-m", "airlock", "--config", str(CONFIG), "ingest",
                    "--identity", "work", "--source", "otter", "demo/notes/work-otter-northwind-sync.txt"],
                   cwd=ROOT, env=ENV, capture_output=True, text=True)
    status, body = post(PROXY, request(str(personal), "Rewrite: Our renewal is contingent on getting the nightly "
                                      "invoice retry fixed before the end of the quarter, so plan accordingly.",
                                      "# weekend-project"))
    check(status == 400 and "passages" in body, f"pasted meeting passage (no keywords) blocked: {body[90:200]}")

    # 3. local model down -> fail closed
    PROCS[2].kill()
    time.sleep(0.3)
    status, body = post(PROXY, request(str(work), "New question about Priya Raman", "nothing"))
    check(status == 400 and "local model" in body, f"local model down -> request refused: {body[:120]}")
    check(CAPTURE.stat().st_size == before, "refused request never reached the wire")
    refused = [json.loads(l) for l in (TMP / "home/audit.jsonl").read_text().splitlines()]
    refused = [e for e in refused if e.get("blocked")]
    check(any("local model" in e["blocked"] and e.get("local_model_status") == "failed" for e in refused),
          f"refusals are in the audit log ({len(refused)} blocked entries)")

    # 4. note takers: a personal Granola note quoting the work Otter transcript
    out = subprocess.run([sys.executable, "-m", "airlock", "--config", str(CONFIG), "ingest",
                          "--identity", "personal", "--source", "granola",
                          "demo/notes/personal-granola-dinner-planning.txt"],
                         cwd=ROOT, env=ENV, capture_output=True, text=True)
    check("cross-identity flag" in out.stdout, f"personal note quoting work meeting is flagged: {out.stdout.strip()}")
    rep = subprocess.run([sys.executable, "-m", "airlock", "--config", str(CONFIG), "report"],
                         cwd=ROOT, env=ENV, capture_output=True, text=True).stdout
    check("granola" in rep and "claude-code" in rep, "after-the-fact report lists both the agent and note-taker flags")
    print(rep)
    audit = (TMP / "home/audit.jsonl").read_text()
    check(not any(s.lower() in audit.lower() for s in SECRETS), "audit log holds no raw private values")
    print("\nall checks passed")


try:
    main()
finally:
    for p in PROCS:
        p.kill()
    shutil.rmtree(TMP, ignore_errors=True)
