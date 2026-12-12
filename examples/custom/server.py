"""Development-only local HTTP adapter for the handbook."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from handbook import answer

from ragguard.evaluation import Request


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 16384 or self.path != "/query":
            self.send_error(400)
            return
        request = Request.model_validate_json(self.rfile.read(size))
        payload = json.dumps(answer(request)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
