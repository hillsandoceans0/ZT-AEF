"""Isolated demo approval authority.

Approver identities/keys are deterministic test fixtures. This service simulates
policy evaluation; it is NOT a human approval UI, IdP, or production signer.
"""
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dynamic_approval import ApprovalPolicy, ApprovalDenied, sign_approval, issue_resource_artifact

RESOURCE_KEY=os.environ["RESOURCE_AUTHORIZATION_KEY"].encode()
APPROVER_KEYS={
    "alice": os.environ.get("APPROVER_ALICE_KEY","demo-alice-key").encode(),
    "bob": os.environ.get("APPROVER_BOB_KEY","demo-bob-key").encode(),
    "carol": os.environ.get("APPROVER_CAROL_KEY","demo-carol-key").encode(),
}
POLICY=ApprovalPolicy(
    os.environ.get("APPROVAL_POLICY_VERSION","policy-dynamic-1"),
    frozenset(APPROVER_KEYS), frozenset({"bob","carol"}),
    {"LOW":(1,0),"HIGH":(2,1),"CRITICAL":(3,2)},
)

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!="/authorize":
            self.send_error(404); return
        try:
            size=int(self.headers.get("Content-Length","0"))
            request=json.loads(self.rfile.read(size) or b"{}")
            now=int(time.time())
            if not isinstance(request,dict):
                raise ApprovalDenied("REQUEST_MUST_BE_OBJECT")
            if request.get("audience")!="demo-resource":
                raise ApprovalDenied("AUDIENCE_MISMATCH")
            if request.get("policy_version")!=POLICY.version:
                raise ApprovalDenied("POLICY_VERSION_MISMATCH")
            # Deterministic simulated approvals for this isolated test harness.
            tier=request.get("impact_tier")
            names={"LOW":("alice",),"HIGH":("alice","bob"),
                   "CRITICAL":("alice","bob","carol")}.get(tier,())
            approvals=tuple(sign_approval(n,request,APPROVER_KEYS[n],now=now)
                            for n in names)
            approved=POLICY.validate(request,approvals,APPROVER_KEYS,now=now)
            token=issue_resource_artifact(request,approved,RESOURCE_KEY,now=now,ttl=120)
            body=json.dumps({"authorization":token,"approvers":list(approved)},
                            sort_keys=True).encode()
            self.send_response(200)
        except (ValueError,TypeError,KeyError,ApprovalDenied) as exc:
            body=json.dumps({"error":str(exc)}).encode()
            self.send_response(403)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self,*_): pass

ThreadingHTTPServer(("0.0.0.0",8091),Handler).serve_forever()
