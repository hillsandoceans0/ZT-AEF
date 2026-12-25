"""Approval issuer: validates independently submitted Ed25519 decisions."""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from dynamic_approval import Approval, ApprovalPolicy, decode_key, issue_resource_artifact

DECISION_URL=os.environ.get("DECISION_URL","http://approval_decisions:8092")
ISSUER_PRIVATE_KEY=decode_key(os.environ["ISSUER_PRIVATE_KEY"])
APPROVER_KEYS={
    "alice": decode_key(os.environ["APPROVER_ALICE_PUBLIC_KEY"]),
    "bob": decode_key(os.environ["APPROVER_BOB_PUBLIC_KEY"]),
    "carol": decode_key(os.environ["APPROVER_CAROL_PUBLIC_KEY"]),
}
POLICY=ApprovalPolicy(os.environ.get("APPROVAL_POLICY_VERSION","policy-dynamic-1"),
    frozenset(APPROVER_KEYS), frozenset({"bob","carol"}),
    {"LOW":(1,0),"HIGH":(2,1),"CRITICAL":(3,2)})

def fetch_decisions(request):
    from urllib.parse import quote
    from dynamic_approval import digest
    url=DECISION_URL+"/decision/"+quote(digest(request))
    req=Request(url,method="GET")
    with urlopen(req,timeout=3) as response:
        result=json.loads(response.read())
    if result.get("request_digest") != digest(request):
        raise PermissionError("DECISION_REQUEST_DIGEST_MISMATCH")
    return result

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/authorize":
            self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            request=json.loads(self.rfile.read(size) or b"{}")
            now=int(time.time())
            if not isinstance(request,dict): raise PermissionError("REQUEST_MUST_BE_OBJECT")
            if request.get("audience")!="demo-resource": raise PermissionError("AUDIENCE_MISMATCH")
            if request.get("policy_version")!=POLICY.version: raise PermissionError("POLICY_VERSION_MISMATCH")
            decision_set=fetch_decisions(request)
            approvals=tuple(Approval(**item) for item in decision_set.get("approvals",[]))
            approved=POLICY.validate(request,approvals,APPROVER_KEYS,now=now)
            token=issue_resource_artifact(request,approved,ISSUER_PRIVATE_KEY,now=now,ttl=120)
            body=json.dumps({"authorization":token,"approvers":list(approved)},sort_keys=True).encode()
            self.send_response(200)
        except HTTPError:
            body=json.dumps({"error":"INDEPENDENT_APPROVALS_NOT_FOUND"}).encode()
            self.send_response(403)
        except (ValueError,TypeError,KeyError,PermissionError) as exc:
            body=json.dumps({"error":str(exc)}).encode()
            self.send_response(403)
        except Exception:
            body=json.dumps({"error":"APPROVAL_DECISION_SERVICE_UNAVAILABLE"}).encode()
            self.send_response(503)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8091),Handler).serve_forever()
