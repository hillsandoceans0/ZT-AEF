"""Protected demo resource. Only the gateway network should reach this service."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN = os.environ["RESOURCE_SHARED_TOKEN"]

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/write":
            self.send_error(404)
            return
        supplied = self.headers.get("X-PEP-Identity", "")
        if not hmac.compare_digest(supplied, TOKEN):
            self.send_error(403, "PEP identity required")
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(size) or b"{}")
        payload = json.dumps({"status": "SUCCEEDED", "stored": body}, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass

ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
