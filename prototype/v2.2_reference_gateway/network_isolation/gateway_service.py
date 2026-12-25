"""Minimal PEP proxy. Demo-only fixed operator approval is held outside the agent."""
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

RESOURCE_URL = os.environ.get("RESOURCE_URL", "http://resource:8081/write")
RESOURCE_TOKEN = os.environ["RESOURCE_SHARED_TOKEN"]
OPERATOR_APPROVAL = os.environ["DEMO_OPERATOR_APPROVAL"]

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/execute":
            self.send_error(404)
            return
        supplied = self.headers.get("X-Demo-Operator-Approval", "")
        if not hmac.compare_digest(supplied, OPERATOR_APPROVAL):
            self.send_error(403, "human approval required")
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) or b"{}"
        try:
            request = Request(RESOURCE_URL, data=body, method="POST",
                              headers={"Content-Type": "application/json",
                                       "X-PEP-Identity": RESOURCE_TOKEN})
            with urlopen(request, timeout=3) as response:
                payload, status = response.read(), response.status
        except Exception:
            self.send_error(502, "resource outcome requires reconciliation")
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
