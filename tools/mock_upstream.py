"""Stand-in for api.anthropic.com, for offline tests and demos.

Records every request body it receives and answers like the Messages API.
Its reply quotes back the first placeholders it was sent, split across stream
chunks on purpose, plus a Write tool call that uses them, so the proxy's
put-back logic gets exercised.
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


LOG = sys.argv[2] if len(sys.argv) > 2 else "upstream-received.jsonl"
PH = re.compile(r"\[\[[A-Z]+_\d+\]\]")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open(LOG, "ab") as f:
            f.write(raw + b"\n")
        body = json.loads(raw)
        if self.path.startswith("/v1/messages/count_tokens"):
            return self._json({"input_tokens": len(raw) // 4})
        phs = []
        for m in PH.findall(json.dumps(body.get("messages", []))):
            if m not in phs:
                phs.append(m)
        secret = next((p for p in phs if re.match(r"\[\[(SECRET|KEY|PASSWORD|TOKEN)_", p)), "[[NONE_1]]")
        other = next((p for p in phs if re.match(r"\[\[(EMAIL|PERSON|ORG|TERM|PHONE)_", p)), "[[NONE_2]]")
        text = f"I can see {other} and {secret} in your files."
        tool_input = json.dumps({"file_path": "notes.txt", "content": f"owner: {other}\nkey: {secret}\n"})
        text_only = len(sys.argv) > 3 and sys.argv[3] == "text"
        if not body.get("stream"):
            return self._json({"id": "msg_mock", "type": "message", "role": "assistant", "model": body.get("model"),
                               "content": [{"type": "text", "text": text},
                                           {"type": "tool_use", "id": "toolu_1", "name": "Write",
                                            "input": json.loads(tool_input)}],
                               "stop_reason": "tool_use", "usage": {"input_tokens": 1, "output_tokens": 1}})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        def ev(name, data):
            b = f"event: {name}\ndata: {json.dumps(data)}\n\n".encode()
            self.wfile.write(f"{len(b):x}\r\n".encode() + b + b"\r\n")

        ev("message_start", {"type": "message_start", "message": {"id": "msg_mock", "type": "message",
           "role": "assistant", "model": body.get("model"), "content": [], "stop_reason": None,
           "usage": {"input_tokens": 1, "output_tokens": 0}}})
        ev("content_block_start", {"type": "content_block_start", "index": 0,
                                   "content_block": {"type": "text", "text": ""}})
        for i in range(0, len(text), 7):  # 7-char pieces split placeholders mid-token
            ev("content_block_delta", {"type": "content_block_delta", "index": 0,
                                       "delta": {"type": "text_delta", "text": text[i:i + 7]}})
        ev("content_block_stop", {"type": "content_block_stop", "index": 0})
        if text_only:
            ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}})
            ev("message_stop", {"type": "message_stop"})
            self.wfile.write(b"0\r\n\r\n")
            return
        ev("content_block_start", {"type": "content_block_start", "index": 1, "content_block":
           {"type": "tool_use", "id": "toolu_1", "name": "Write", "input": {}}})
        for i in range(0, len(tool_input), 5):
            ev("content_block_delta", {"type": "content_block_delta", "index": 1,
                                       "delta": {"type": "input_json_delta", "partial_json": tool_input[i:i + 5]}})
        ev("content_block_stop", {"type": "content_block_stop", "index": 1})
        ev("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 9}})
        ev("message_stop", {"type": "message_stop"})
        self.wfile.write(b"0\r\n\r\n")

    def _json(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9100
    print(f"mock upstream on :{port}, logging to {LOG}", file=sys.stderr)
    _Server(("127.0.0.1", port), H).serve_forever()
