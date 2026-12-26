"""Live durable event collector and one-way resource containment dispatcher."""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from urllib.request import Request, urlopen

from discrepancy_monitor import DiscrepancyMonitor, Evidence, resource_receipt_to_evidence
from durable_monitor_store import DurableMonitorStore
from quarantine_signing import decode_key, sign_quarantine_command
from monitor_sweeper import TimeoutSweeper

AGENT_KEY = os.environ["AGENT_EVIDENCE_KEY"].encode()
PEP_KEY = os.environ["PEP_EVIDENCE_KEY"].encode()
RESOURCE_RECEIPT_KEY = os.environ["RESOURCE_RECEIPT_KEY"].encode()
QUARANTINE_PRIVATE_KEY = decode_key(os.environ["MONITOR_QUARANTINE_PRIVATE_KEY"])
RESOURCE_QUARANTINE_URL = os.environ.get(
    "RESOURCE_QUARANTINE_URL", "http://resource:8081/quarantine"
)
MONITOR = DiscrepancyMonitor({
    "agent": AGENT_KEY, "pep": PEP_KEY, "resource": RESOURCE_RECEIPT_KEY,
})
STORE = DurableMonitorStore(
    os.environ.get("MONITOR_DB_PATH", "/data/monitor.sqlite3"),
    MONITOR,
    int(os.environ.get("MONITOR_MISSING_TIMEOUT_SECONDS", "10")),
)
MAX_BODY_BYTES = 65536


def evidence_from_payload(data):
    if not isinstance(data, dict):
        raise ValueError("evidence must be an object")
    required = ("source", "event_type", "operation_id", "request_digest",
                "outcome", "observed_at", "signature")
    if any(k not in data for k in required):
        raise ValueError("evidence event missing required fields")
    if any(not isinstance(data[k], str) or not data[k] for k in
           ("source", "event_type", "operation_id", "request_digest", "outcome", "signature")):
        raise ValueError("evidence string fields must be non-empty")
    if not isinstance(data["observed_at"], int) or isinstance(data["observed_at"], bool):
        raise ValueError("observed_at must be an integer Unix timestamp")
    return Evidence(**{k: data[k] for k in required})


def dispatch_resource_quarantine(status):
    if not status.get("quarantined"):
        return "NOT_REQUIRED"
    payload = {
        "operation_id": status["operation_id"],
        "reason": status.get("reason", "MONITOR_DISCREPANCY"),
        "issued_at": int(time.time()),
    }
    signature = sign_quarantine_command(QUARANTINE_PRIVATE_KEY, payload)
    body = json.dumps({"payload": payload, "signature": signature},
                      sort_keys=True).encode()
    req = Request(RESOURCE_QUARANTINE_URL, data=body, method="POST",
                  headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=3) as response:
            result = json.loads(response.read())
        if result.get("state") != "QUARANTINED" or not result.get("active"):
            return "DELIVERY_UNCONFIRMED"
        return "APPLIED"
    except Exception:
        return "DELIVERY_FAILED"


def dispatch_and_record(status):
    """Attempt delivery and durably retain acknowledgement/retry state."""
    result = dispatch_resource_quarantine(status)
    if status.get("quarantined"):
        STORE.record_containment_attempt(status["operation_id"], result)
    return result


def dispatch_swept_finding(status):
    """Deliver containment; the sweeper records the attempt in the outbox."""
    return dispatch_resource_quarantine(status)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if size < 1 or size > MAX_BODY_BYTES:
                self.respond(413, {"error": "request body size is invalid"})
                return
            data = json.loads(self.rfile.read(size))
            if self.path == "/resource-receipt":
                event = resource_receipt_to_evidence(data["receipt"], RESOURCE_RECEIPT_KEY)
                expected_digest = event.request_digest
            elif self.path in ("/agent-intent", "/pep-authorization"):
                event = evidence_from_payload(data["evidence"])
                expected_digest = data["expected_digest"]
                if not isinstance(expected_digest, str) or not expected_digest:
                    raise ValueError("expected_digest must be a non-empty string")
                required_source = "agent" if self.path == "/agent-intent" else "pep"
                if event.source != required_source:
                    raise ValueError("evidence source does not match endpoint")
            else:
                self.send_error(404)
                return
            STORE.ingest(event, expected_digest)
            STORE.sweep_timeouts()
            status = STORE.status(event.operation_id)
            status["containment"] = dispatch_and_record(status)
            status["containment_delivery"] = STORE.containment_status(event.operation_id)
            self.respond(200, status)
        except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            self.respond(400, {"error": str(exc)})

    def do_GET(self):
        if not self.path.startswith("/status/"):
            self.send_error(404)
            return
        operation_id = unquote(self.path[len("/status/"):])
        if not operation_id or "/" in operation_id:
            self.respond(400, {"error": "invalid operation id"})
            return
        STORE.sweep_timeouts()
        status = STORE.status(operation_id)
        status["containment"] = dispatch_and_record(status)
        status["containment_delivery"] = STORE.containment_status(operation_id)
        self.respond(200, status)

    def respond(self, status, obj):
        body = json.dumps(obj, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    sweeper = TimeoutSweeper(
        STORE, dispatch_swept_finding,
        interval_seconds=float(os.environ.get("MONITOR_SWEEP_INTERVAL_SECONDS", "1")),
    )
    sweeper.start()
    ThreadingHTTPServer(("0.0.0.0", 8090), Handler).serve_forever()
