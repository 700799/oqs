#!/usr/bin/env python3
"""Run the whole thing on one machine: the page plus instant scanning.

    python serve.py            # http://127.0.0.1:8000
    python serve.py 0.0.0.0 80

Put it behind HTTPS (a reverse proxy) before exposing it to the internet.
"""

import functools
import importlib.util
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("scan_api", os.path.join(ROOT, "api", "scan.py"))
scan_api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_api)


class Handler(scan_api.handler, SimpleHTTPRequestHandler):
    def _is_api(self):
        return self.path.split("?", 1)[0].rstrip("/") == "/api/scan"

    def do_GET(self):
        if self._is_api():
            return scan_api.handler.do_GET(self)
        return SimpleHTTPRequestHandler.do_GET(self)

    def do_POST(self):
        if self._is_api():
            return scan_api.handler.do_POST(self)
        self.send_error(404)


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8000
    server = ThreadingHTTPServer((host, port), functools.partial(Handler, directory=os.path.join(ROOT, "public")))
    print("PQ Scan on http://%s:%d" % (host, port))
    server.serve_forever()
