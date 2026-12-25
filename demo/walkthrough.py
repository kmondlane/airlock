"""A 60-second airlock walkthrough you can run anywhere: no Ollama, no API key, no network.

  python3 demo/walkthrough.py            rules only
  python3 demo/walkthrough.py --ollama   also use your local model (Ollama on localhost:11434)

It starts a stand-in for the Anthropic API (tools/mock_upstream.py) and a wiretap that records
every byte that would have left your machine (tools/tap.py), then plays Claude Code's requests
through airlock using the made-up company in demo/. Everything printed is what really happened
on this run. Nothing touches ~/.airlock or port 8787: it uses a temporary folder and free ports.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK, PERSONAL = ROOT / "demo/work-repo", ROOT / "demo/personal-repo"
# the made-up private details in demo/work-repo that must never reach the API
PRIVATE = ["sk_test_51DemoOnlyNotARealKey9xQ2mZ7", "nwh-7f3a9c2e81d4b6a05e", "Tr0ub4dor-demo",
           "dana.whitfield@northwindhealth.com", "Dana Whitfield", "Marcus Oyelaran",
           "Northwind Health", "(617) 555-0142", "Bluefin"]
B, D, G, R, Y, X = ("\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[33m", "\033[0m") \
    if sys.stdout.isatty() and os.name != "nt" else ("",) * 6


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Demo:
    def __init__(self, ollama: bool):
        self.tmp = Path(tempfile.mkdtemp(prefix="airlock-walkthrough-"))
        self.env = dict(os.environ, AIRLOCK_HOME=str(self.tmp / "home"), PYTHONPATH=str(ROOT))
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            self.env.pop(k, None)
        self.procs: list[subprocess.Popen] = []
        self.capture = self.tmp / "capture.log"
        cfg = json.loads((ROOT / "demo/airlock.config.json").read_text())
        cfg["identities"]["work"]["paths"] = [str(WORK)]
        cfg["identities"]["personal"]["paths"] = [str(PERSONAL)]
        cfg["env_paths"] = [str(WORK)]
        cfg["local_model"]["enabled"] = ollama
        cfg["desktop_notifications"] = False
        self.cfg = self.tmp / "config.json"
        self.cfg.write_text(json.dumps(cfg, indent=2))
        self.up, self.tap = free_port(), free_port()
        self.proxy = None
        self.port = None

    # ---------------------------------------------------------------- plumbing
    def start(self, *args, port: int) -> subprocess.Popen:
        log = open(self.tmp / f"proc{len(self.procs)}.log", "w")
        p = subprocess.Popen([sys.executable, *args], cwd=ROOT, env=self.env, stdout=log,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.procs.append(p)
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                return p
            except OSError:
                if p.poll() is not None:
                    break
                time.sleep(0.2)
        raise SystemExit(f"couldn't start {args}: see {log.name}")

    def serve(self, *extra):
        if self.proxy:
            self.proxy.terminate()
            self.proxy.wait(5)
        self.port = free_port()
        self.proxy = self.start("-m", "airlock", "--config", str(self.cfg), "serve", "--port", str(self.port),
                                "--upstream", f"http://127.0.0.1:{self.tap}", *extra, port=self.port)

    def airlock(self, *args) -> str:
        r = subprocess.run([sys.executable, "-m", "airlock", "--config", str(self.cfg), *args],
                           cwd=ROOT, env=self.env, capture_output=True, text=True)
        return (r.stdout + r.stderr).strip()

    def post(self, cwd: Path, text: str, tool_text: str) -> tuple[int, str]:
        # shaped like a Claude Code request: the working folder is in a <system-reminder>
        body = {"model": "claude", "max_tokens": 500, "stream": True,
                "tools": [{"name": "Read", "description": "Read a file", "input_schema": {"type": "object"}}],
                "system": [{"type": "text", "text": "You are Claude Code."}],
                "messages": [
                    {"role": "user", "content": [
                        {"type": "text", "text": f"<system-reminder>\n - Primary working directory: {cwd}\n"
                                                 "</system-reminder>"},
                        {"type": "text", "text": text}]},
                    {"role": "assistant", "content": [{"type": "tool_use", "id": "t0", "name": "Read",
                                                       "input": {"file_path": f"{cwd}/customers.csv"}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t0",
                                                  "content": tool_text}]}]}
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        c.request("POST", "/v1/messages", body=json.dumps(body),
                  headers={"Content-Type": "application/json", "x-api-key": "demo",
                           # what `airlock run` adds: only sessions it started may use the proxy
                           "x-airlock-token": (self.tmp / "home" / "token").read_text()})
        r = c.getresponse()
        out = r.status, r.read().decode()
        c.close()
        return out

    def wire(self) -> str:
        return self.capture.read_text(errors="replace") if self.capture.exists() else ""

    def close(self):
        for p in self.procs:
            p.kill()
            p.wait()
        shutil.rmtree(self.tmp, ignore_errors=True)


def answer_text(sse: str) -> str:
    text = ""
    for line in sse.splitlines():
        if line.startswith("data:"):
            text += json.loads(line[5:]).get("delta", {}).get("text", "")
    return text


def beat(n: int, title: str):
    print(f"\n{B}{n}. {title}{X}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ollama", action="store_true", help="also run your local model (Ollama)")
    args = ap.parse_args()
    d = Demo(args.ollama)
    problems: list[str] = []
    try:
        d.start(str(ROOT / "tools/mock_upstream.py"), str(d.up), str(d.tmp / "upstream.jsonl"), "text", port=d.up)
        d.start(str(ROOT / "tools/tap.py"), str(d.tap), f"http://127.0.0.1:{d.up}", str(d.capture), port=d.tap)
        d.serve()
        mode = "rules and your local model" if args.ollama else "rules only (add --ollama to use your local model)"
        print(f"{B}airlock walkthrough{X} {D}({mode}; the API and every name here are stand-ins){X}")

        beat(1, "Claude Code reads your work repo: .env, customers.csv, billing.py")
        files = "\n".join((WORK / f).read_text() for f in (".env", "customers.csv", "billing.py"))
        status, sse = d.post(WORK, "Why does charging Dana Whitfield fail every night?", files)
        wire = d.wire()
        leaked = [p for p in PRIVATE if p.lower() in wire.lower()]
        sent = sorted(set(re.findall(r"\[\[[A-Z]+_\d+\]\]", wire)))
        print(f"   request: HTTP {status}, {len(files):,} characters of files in it")
        print(f"   private values in what left the machine: "
              + (f"{G}0 of {len(PRIVATE)}{X}" if not leaked else f"{R}{len(leaked)} ({', '.join(leaked)}){X}"))
        print(f"   sent instead: {', '.join(sent[:8])}{' ...' if len(sent) > 8 else ''}")
        if status != 200 or leaked:
            problems.append(f"beat 1: HTTP {status}, leaked {leaked}")
        print(f"   answer you see, values put back on your machine: {D}{answer_text(sse)[:150]!r}{X}")

        beat(2, "You paste a line from a work meeting into a personal session")
        d.airlock("ingest", "--identity", "work", "--source", "otter",
                  str(ROOT / "demo/notes/work-otter-northwind-sync.txt"))
        paste = ("Make this casual for a text: Our renewal is contingent on getting the nightly invoice "
                 "retry fixed before the end of the quarter.")
        before = len(d.wire())
        status, body = d.post(PERSONAL, paste, "# weekend project")
        msg = json.loads(body).get("error", {}).get("message", body) if status != 200 else "sent"
        print(f"   HTTP {status}: {Y}{msg[:170]}{X}")
        print(f"   bytes that reached the API for it: {G}{len(d.wire()) - before}{X}")
        if status != 400 or len(d.wire()) != before:
            problems.append(f"beat 2: expected a block, got HTTP {status}")

        beat(3, "Your own patterns: a ticket ID only you know is private")
        note = d.tmp / "standup.txt"
        note.write_text("Blocked on NWH-2291 until the billing fix ships.\n")
        print(f"   before: {d.airlock('scan', '--no-llm', str(note)).splitlines()[-1]}")
        raw = json.loads(d.cfg.read_text())
        raw["custom_rules"] = [{"name": "ticket", "pattern": "NWH-[0-9]+", "type": "TICKET", "identity": "work"}]
        d.cfg.write_text(json.dumps(raw, indent=2))
        print(f"   after adding a custom rule: {d.airlock('scan', '--no-llm', str(note)).splitlines()[-1]}")

        beat(4, "A false positive: a public name you do want the model to see")
        talk = d.tmp / "talk.txt"
        talk.write_text("Open the talk with a quote from Ada Lovelace.\n")
        print(f"   before: {d.airlock('scan', '--no-llm', str(talk)).splitlines()[-1]}")
        d.airlock("allow", "Ada Lovelace")
        print(f"   after `airlock allow \"Ada Lovelace\"`: {d.airlock('scan', '--no-llm', str(talk)).splitlines()[-1]}")

        beat(5, "Monitor mode: try it on real work before it changes anything")
        d.serve("--monitor")
        before = len(d.wire())
        status, _ = d.post(PERSONAL, paste, "# weekend project")
        went = paste[30:70] in d.wire()[before:]
        print(f"   the same paste: HTTP {status}, sent unchanged: {went}")
        if status != 200 or not went:
            problems.append(f"beat 5: monitor mode changed the request (HTTP {status})")
        for line in d.airlock("report").splitlines():
            if "monitor mode" in line or "would block" in line:
                print(f"   report: {line.strip()}")

        beat(6, "After the fact: airlock report")
        for line in d.airlock("report").splitlines()[:6]:
            print(f"   {line}")
        print(f"\n{D}Next: pipx install git+https://github.com/kmondlane/airlock@v0.3.0, then airlock init, "
              f"airlock doctor, and airlock run --monitor -- claude{X}")
    finally:
        d.close()
    if problems:
        print(f"\n{R}walkthrough found problems:{X} " + "; ".join(problems))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
