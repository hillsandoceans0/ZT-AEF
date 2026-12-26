"""Protected resource with independent authorization and quarantine enforcement."""
import hashlib
import hmac
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

from dynamic_approval import decode_key, verify_dynamic_resource_artifact
from quarantine_signing import decode_key as decode_quarantine_key
from resource_quarantine import ResourceQuarantine

ISSUER_PUBLIC_KEY = decode_key(os.environ["ISSUER_PUBLIC_KEY"])
RECEIPT_KEY = os.environ["RESOURCE_RECEIPT_KEY"].encode()
QUARANTINE_PUBLIC_KEY = decode_quarantine_key(os.environ["RESOURCE_QUARANTINE_PUBLIC_KEY"])
MONITOR_URL = os.environ.get("MONITOR_URL", "http://monitor:8090")
QUARANTINE = ResourceQuarantine(
    os.environ.get("RESOURCE_STATE_DB_PATH", "/data/resource_state.sqlite3"),
    QUARANTINE_PUBLIC_KEY,
)
lock = threading.Lock()


def signed_receipt(payload):
    return {"payload": payload,
            "signature": hmac.new(RECEIPT_KEY, canonical(payload), hashlib.sha256).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def send_receipt(receipt):
    body = json.dumps({"receipt": receipt}, sort_keys=True).encode()
    req = Request(MONITOR_URL + "/resource-receipt", data=body, method="POST",
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=3) as response:
        return response.read()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path == "/quarantine":
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if size < 1 or size > 16384:
                    self.respond(413, {"error": "invalid quarantine command size"})
                    return
                command = json.loads(self.rfile.read(size))
                with lock:
                    state = QUARANTINE.apply(command, int(time.time()))
                self.respond(200, {"state": "QUARANTINED", **state})
            except (ValueError, TypeError, PermissionError) as exc:
                self.respond(403, {"error": str(exc)})
            return

        if self.path != "/write":
            self.send_error(404)
            return
        with lock:
            quarantine = QUARANTINE.status()
            if quarantine["active"]:
                self.respond(423, {"error": "resource quarantined",
                                   "reason": quarantine["reason"],
                                   "operation_id": quarantine["operation_id"]})
                return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > 65536:
                self.respond(413, {"error": "invalid resource request size"})
                return
            body = json.loads(self.rfile.read(size))
            token = json.loads(self.headers.get("X-Resource-Authorization", "null"))
            auth = verify_dynamic_resource_artifact(token, body, ISSUER_PUBLIC_KEY)
        except (ValueError, TypeError, PermissionError) as exc:
            self.respond(403, {"error": str(exc)})
            return

        op = auth["operation_id"]
        committed = QUARANTINE.apply_write(op, auth["request_digest"], body, int(time.time()))
        if committed["status"] == "QUARANTINED":
            self.respond(423, {"error": "resource quarantined",
                               "reason": committed["reason"],
                               "operation_id": committed["quarantine_operation_id"]})
            return
        if committed["status"] == "REPLAY_REJECTED":
            self.respond(409, {"error": "resource-side replay rejected"})
            return
        receipt = signed_receipt({
            "source": "protected-resource", "operation_id": op,
            "request_digest": auth["request_digest"], "outcome": "SUCCEEDED",
            "resource_sequence": QUARANTINE.write_count(), "observed_at": int(time.time()),
        })
        try:
            send_receipt(receipt)
        except Exception:
            self.respond(503, {"error": "effect may have occurred; receipt delivery failed; outcome UNKNOWN"})
            return
        self.respond(200, {"status": "SUCCEEDED", "stored": body,
                           "authorization": auth, "resource_receipt": receipt})

    def respond(self, status, obj):
        payload = json.dumps(obj, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
