"""Vercel serverless function: /api/scan. All logic lives in scanner/webapi.py."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner import webapi  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def _client_ip(self):
        # Vercel sets these headers itself; elsewhere only the socket address is trusted.
        if os.environ.get("VERCEL"):
            forwarded = self.headers.get("x-real-ip") or self.headers.get("x-forwarded-for", "")
            if forwarded:
                return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def _respond(self, method):
        length = min(int(self.headers.get("content-length") or 0), webapi.MAX_BODY + 1)
        body = self.rfile.read(length) if length else b""
        headers = {k.lower(): v for k, v in self.headers.items()}
        try:
            status, payload = webapi.handle(method, headers, body, self._client_ip())
        except Exception:
            status, payload = 500, {"error": "The scan failed unexpectedly."}
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._respond("GET")

    def do_POST(self):
        self._respond("POST")

    def log_message(self, *args):
        pass
