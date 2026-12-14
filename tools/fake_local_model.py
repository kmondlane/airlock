"""TEST DOUBLE for a local model, for machines that can't run Ollama.

Speaks the same OpenAI-compatible endpoint Ollama serves, but finds names with
a crude rule (runs of capitalised words). Use real Ollama for anything real.
  python3 tools/fake_local_model.py 11434
"""
import json, re, sys
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class _Server(ThreadingHTTPServer):
    """Skips the reverse-DNS lookup in HTTPServer.server_bind, which can stall startup for
    half a minute on macOS before the port starts listening."""
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


NAME = re.compile(r"\b([A-Z][a-z]+(?: [A-Z][a-z]+){1,2})\b")
SKIP = {"Primary Working", "Claude Code", "The User", "Thank You"}
FAIL = "--fail" in sys.argv


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):  # Ollama's model list, for `airlock doctor`
        if self.path != "/api/tags":
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        out = json.dumps({"models": [{"name": "qwen2.5:3b", "model": "qwen2.5:3b"}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if FAIL:
            self.send_response(500); self.end_headers(); return
        text = body["messages"][-1]["content"]
        if "response_format" not in body:  # free-text call (airlock ask): canned generic reply
            reply = ("How do I make a nightly job that retries failed Stripe payment intents safely?"
                     if "smallest" in body["messages"][0]["content"] else "[fake local model] " + text[-200:])
            out = json.dumps({"choices": [{"message": {"role": "assistant", "content": reply}}]}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers()
            self.wfile.write(out); return
        items = [{"text": m, "type": "ORG" if m.split()[-1] in ("Health", "Inc", "Labs", "Corp") else "PERSON"}
                 for m in dict.fromkeys(NAME.findall(text)) if m not in SKIP]
        out = json.dumps({"choices": [{"message": {"role": "assistant",
                                                   "content": json.dumps({"private": items, "unsure": False})}}]})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out.encode())


port = int([a for a in sys.argv[1:] if a.isdigit()][0]) if any(a.isdigit() for a in sys.argv[1:]) else 11434
_Server(("127.0.0.1", port), H).serve_forever()
