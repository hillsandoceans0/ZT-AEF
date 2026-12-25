"""Minimal PEP proxy. Demo-only fixed operator approval is held outside the agent."""
import hashlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

RESOURCE_URL = os.environ.get("RESOURCE_URL", "http://resource:8081/write")
RESOURCE_TOKEN = os.environ["RESOURCE_SHARED_TOKEN"]
APPROVED_BODY = json.dumps({"operation_id": "demo-op-001", "action": "write",
                            "record": {"message": "authorized via PEP"}},
                           sort_keys=True, separators=(",", ":")).encode()
used = set()
lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/execute":
            self.send_error(404)
            return
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size) or b"{}"
        # A fixed, out-of-band approved request fixture; not a live approval system.
        if body != APPROVED_BODY:
            self.send_error(403, "request is outside the pre-approved fixture")
            return
        with lock:
            if "demo-op-001" in used:
                self.send_error(409, "operation already consumed")
                return
            used.add("demo-op-001")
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
