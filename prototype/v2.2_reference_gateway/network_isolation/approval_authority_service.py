"""Approval issuer: consumes independently submitted decisions; never self-approves.

This isolated prototype uses deterministic HMAC test identities, not human identity
proof or production-grade asymmetric signatures.
"""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from dynamic_approval import Approval, ApprovalPolicy, ApprovalDenied, issue_resource_artifact

RESOURCE_KEY=os.environ["RESOURCE_AUTHORIZATION_KEY"].encode()
DECISION_URL=os.environ.get("DECISION_URL","http://approval_decisions:8092")
APPROVER_KEYS={
    "alice": os.environ.get("APPROVER_ALICE_KEY","demo-alice-key").encode(),
    "bob": os.environ.get("APPROVER_BOB_KEY","demo-bob-key").encode(),
    "carol": os.environ.get("APPROVER_CAROL_KEY","demo-carol-key").encode(),
}
POLICY=ApprovalPolicy(os.environ.get("APPROVAL_POLICY_VERSION","policy-dynamic-1"),
    frozenset(APPROVER_KEYS), frozenset({"bob","carol"}),
    {"LOW":(1,0),"HIGH":(2,1),"CRITICAL":(3,2)})

def fetch_decisions(request):
    from urllib.parse import quote
    url=DECISION_URL+"/decision/"+quote(__import__("hashlib").sha256(
        __import__("json").dumps(request,sort_keys=True,separators=(",",":"),
        ensure_ascii=False,allow_nan=False).encode()).hexdigest())
    req=Request(url,method="GET")
    with urlopen(req,timeout=3) as response:
        return json.loads(response.read())

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/authorize":
            self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            request=json.loads(self.rfile.read(size) or b"{}")
            now=int(time.time())
            if not isinstance(request,dict): raise ApprovalDenied("REQUEST_MUST_BE_OBJECT")
            if request.get("audience")!="demo-resource": raise ApprovalDenied("AUDIENCE_MISMATCH")
            if request.get("policy_version")!=POLICY.version: raise ApprovalDenied("POLICY_VERSION_MISMATCH")
            # Decision service is on a separate admin-only network. Missing decisions fail closed.
            decision_set=fetch_decisions(request)
            approvals=tuple(Approval(**item) for item in decision_set.get("approvals",[]))
            approved=POLICY.validate(request,approvals,APPROVER_KEYS,now=now)
            token=issue_resource_artifact(request,approved,RESOURCE_KEY,now=now,ttl=120)
            body=json.dumps({"authorization":token,"approvers":list(approved)},sort_keys=True).encode()
            self.send_response(200)
        except HTTPError as exc:
            body=json.dumps({"error":"INDEPENDENT_APPROVALS_NOT_FOUND"}).encode()
            self.send_response(403)
        except (ValueError,TypeError,KeyError,ApprovalDenied) as exc:
            body=json.dumps({"error":str(exc)}).encode()
            self.send_response(403)
        except Exception as exc:
            body=json.dumps({"error":"APPROVAL_DECISION_SERVICE_UNAVAILABLE"}).encode()
            self.send_response(503)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8091),Handler).serve_forever()
