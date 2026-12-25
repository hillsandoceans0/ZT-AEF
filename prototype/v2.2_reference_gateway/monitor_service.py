"""Live event collector for the v2.2 discrepancy-monitor demonstration.

The monitor receives signed agent intent and PEP authorization events plus a
resource-signed receipt. HMAC keys are lab fixtures shared with the verifier;
this is not a production trust or durable audit service.
"""
import json, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from discrepancy_monitor import (
    DiscrepancyMonitor, Evidence, resource_receipt_to_evidence,
)

AGENT_KEY=os.environ["AGENT_EVIDENCE_KEY"].encode()
PEP_KEY=os.environ["PEP_EVIDENCE_KEY"].encode()
RESOURCE_RECEIPT_KEY=os.environ["RESOURCE_RECEIPT_KEY"].encode()
MONITOR=DiscrepancyMonitor({"agent":AGENT_KEY,"pep":PEP_KEY,
                            "resource":RESOURCE_RECEIPT_KEY})
events={}
expected={}
results={}
lock=threading.RLock()

def evidence_from_payload(data):
    required=("source","event_type","operation_id","request_digest","outcome","observed_at","signature")
    if any(k not in data for k in required):
        raise ValueError("evidence event missing required fields")
    return Evidence(**{k:data[k] for k in required})

def snapshot(operation_id):
    finding=results.get(operation_id)
    if finding is None and operation_id not in results:
        return {"operation_id":operation_id,"state":"WAITING_FOR_EVIDENCE",
                "received_sources":[e.source for e in events.get(operation_id,[])]}
    if finding is None:
        return {"operation_id":operation_id,"state":"CONSISTENT",
                "quarantined":operation_id in MONITOR.quarantined_scopes}
    return {"operation_id":operation_id,"state":"DISCREPANCY",
            "reason":finding.reason,"sources":list(finding.sources),
            "quarantined":operation_id in MONITOR.quarantined_scopes}

def ingest(event, expected_digest):
    op=event.operation_id
    with lock:
        if op in results:
            # Do not silently re-evaluate or overwrite a completed operation.
            events.setdefault(op,[]).append(event)
            return snapshot(op)
        expected.setdefault(op,expected_digest)
        if expected[op]!=expected_digest:
            events.setdefault(op,[]).append(event)
            results[op]=MONITOR._finding(op,"EXPECTED_DIGEST_DISAGREEMENT",events[op])
            return snapshot(op)
        events.setdefault(op,[]).append(event)
        sources={e.source for e in events[op]}
        if sources=={"agent","pep","resource"} or len(events[op])>=3:
            results[op]=MONITOR.evaluate(op,expected[op],tuple(events[op]),int(__import__("time").time()))
        return snapshot(op)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size=int(self.headers.get("Content-Length","0"))
            data=json.loads(self.rfile.read(size) or b"{}")
            if self.path=="/resource-receipt":
                event=resource_receipt_to_evidence(data["receipt"],RESOURCE_RECEIPT_KEY)
                expected_digest=event.request_digest
            elif self.path in ("/agent-intent","/pep-authorization"):
                event=evidence_from_payload(data["evidence"])
                expected_digest=data["expected_digest"]
                required_source="agent" if self.path=="/agent-intent" else "pep"
                if event.source!=required_source:
                    raise ValueError("evidence source does not match endpoint")
            else:
                self.send_error(404); return
            result=ingest(event,expected_digest)
            self.respond(200,result)
        except (ValueError,KeyError,TypeError) as exc:
            self.respond(400,{"error":str(exc)})

    def do_GET(self):
        if not self.path.startswith("/status/"):
            self.send_error(404); return
        op=self.path.split("/",2)[-1]
        with lock:
            self.respond(200,snapshot(op))

    def respond(self,status,obj):
        body=json.dumps(obj,sort_keys=True).encode()
        self.send_response(status); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8090),Handler).serve_forever()
