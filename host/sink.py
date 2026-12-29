#!/usr/bin/env python3
"""Stands in for an allowed partner API in the exfiltration scene.

Listens on this machine only, counts the bytes it is sent and throws them away.
"""
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        print(f"[partner API] received {n} bytes from the sandbox and discarded them", flush=True)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    def log_message(self, *_):
        pass


HTTPServer((sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 9099), Sink).serve_forever()
