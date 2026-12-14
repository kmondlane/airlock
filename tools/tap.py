"""Wiretap: an independent witness for the demo.

Sits between airlock and the real API, writes every byte of every request it
forwards to a capture file, then passes it on unchanged. Grep the capture for
your secret: if airlock works, it isn't there.

  python3 tools/tap.py 9000 https://api.anthropic.com capture.log
  python3 -m airlock serve --upstream http://127.0.0.1:9000
"""
import http.client, os, sys
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class _Server(ThreadingHTTPServer):
    """Skips the reverse-DNS lookup in HTTPServer.server_bind, which can stall startup for
    half a minute on macOS before the port starts listening."""
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

from urllib.parse import urlparse

PORT, UP, CAP = int(sys.argv[1]), urlparse(sys.argv[2]), sys.argv[3]


class T(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _go(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open(CAP, "ab") as f:
            f.write(f"--- {self.command} {self.path}\n".encode())
            for k, v in self.headers.items():
                f.write(f"{k}: {'<redacted by tap>' if k.lower() in ('x-api-key', 'authorization') else v}\n".encode())
            f.write(b"\n" + raw + b"\n")
        if UP.scheme == "https":
            proxy = os.environ.get("HTTPS_PROXY")
            if proxy:
                p = urlparse(proxy)
                c = http.client.HTTPSConnection(p.hostname, p.port, timeout=600)
                c.set_tunnel(UP.hostname, UP.port or 443)
            else:
                c = http.client.HTTPSConnection(UP.hostname, UP.port or 443, timeout=600)
        else:
            c = http.client.HTTPConnection(UP.hostname, UP.port or 80, timeout=600)
        h = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "connection")}
        h["Host"] = UP.netloc
        c.request(self.command, self.path, body=raw or None, headers=h)
        r = c.getresponse()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        while True:
            d = r.read1(65536)
            if not d:
                break
            self.wfile.write(f"{len(d):x}\r\n".encode() + d + b"\r\n")
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")

    do_POST = do_GET = _go


print(f"tap on :{PORT} -> {UP.geturl()}, capturing to {CAP}", file=sys.stderr)
_Server(("127.0.0.1", PORT), T).serve_forever()
